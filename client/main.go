// Command tkey-ed448-sign signs a file with the Ed448ph device app.
package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"time"

	"github.com/tillitis/tkeyclient"
)

const (
	signerUSSPrefix = "tkey-ed448-signer:v1:ed448ph\x00"
	prehashSize     = 64
	publicKeySize   = 57
	signatureSize   = 114
)

type command struct {
	code byte
	size tkeyclient.CmdLen
}

func (c command) Code() byte                    { return c.code }
func (c command) CmdLen() tkeyclient.CmdLen     { return c.size }
func (c command) Endpoint() tkeyclient.Endpoint { return tkeyclient.DestApp }
func (c command) String() string                { return fmt.Sprintf("Ed448 command 0x%02x", c.code) }

type deviceIO interface {
	Write([]byte) error
	ReadFrame(tkeyclient.Cmd, int) ([]byte, tkeyclient.FramingHdr, error)
}

type signer struct {
	device        deviceIO
	id            int
	keygenElapsed time.Duration
}

// send writes a zero-padded frame and advances the request ID.
func (s *signer) send(cmd command, payload []byte) error {
	s.id = (s.id + 1) & 3
	frame, err := tkeyclient.NewFrameBuf(cmd, s.id)
	if err != nil {
		return err
	}
	if len(payload) > len(frame)-2 {
		return errors.New("request payload too large")
	}
	copy(frame[2:], payload)
	return s.device.Write(frame)
}

// receive reads one reply to the current request.
func (s *signer) receive(response command) ([]byte, error) {
	reply, _, err := s.device.ReadFrame(response, s.id)
	if err != nil {
		return nil, err
	}
	if len(reply) < 2 || reply[1] != response.code {
		return nil, errors.New("unexpected device response")
	}
	return reply[2:], nil
}

// exchange writes a request and reads its response.
func (s *signer) exchange(cmd command, response command, payload []byte) ([]byte, error) {
	if err := s.send(cmd, payload); err != nil {
		return nil, err
	}
	return s.receive(response)
}

// timedReply measures elapsed host time between two equally sized device frames.
func (s *signer) timedReply(done command) ([]byte, time.Duration, error) {
	if _, err := s.receive(command{0x10, tkeyclient.CmdLen128}); err != nil {
		return nil, 0, fmt.Errorf("wait for operation start: %w", err)
	}
	started := time.Now()
	reply, err := s.receive(done)
	return reply, time.Since(started), err
}

// publicKey checks app identity, then returns its raw Ed448 public key.
func (s *signer) publicKey(appName string) ([]byte, error) {
	version := uint32(1)
	if appName == "tk1 e44m" {
		version = 2
	}
	identity, err := s.exchange(command{0x09, tkeyclient.CmdLen1}, command{0x0a, tkeyclient.CmdLen32}, nil)
	if err != nil {
		return nil, fmt.Errorf("read app identity: %w", err)
	}
	if len(identity) < 12 || string(identity[:8]) != appName ||
		binary.LittleEndian.Uint32(identity[8:12]) != version {
		return nil, fmt.Errorf("expected %q version %d; reconnect TKey to load the requested app", appName, version)
	}
	if appName == "tk1 e44m" {
		if err := s.send(command{0x0f, tkeyclient.CmdLen1}, nil); err != nil {
			return nil, fmt.Errorf("start key generation: %w", err)
		}
		_, elapsed, err := s.timedReply(command{0x11, tkeyclient.CmdLen128})
		if err != nil {
			return nil, fmt.Errorf("time key generation: %w", err)
		}
		s.keygenElapsed = elapsed
	}
	key, err := s.exchange(command{0x01, tkeyclient.CmdLen1}, command{0x02, tkeyclient.CmdLen128}, nil)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	if len(key) < publicKeySize {
		return nil, errors.New("short public key response")
	}
	return key[:publicKeySize], nil
}

// loadPrehash sends the fixed-size SHAKE256 digest.
func (s *signer) loadPrehash(digest [prehashSize]byte) error {
	size := [4]byte{prehashSize}
	for _, frame := range []struct {
		cmd      command
		response command
		payload  []byte
	}{
		{command{0x03, tkeyclient.CmdLen32}, command{0x04, tkeyclient.CmdLen4}, size[:]},
		{command{0x05, tkeyclient.CmdLen128}, command{0x06, tkeyclient.CmdLen4}, digest[:]},
	} {
		reply, err := s.exchange(frame.cmd, frame.response, frame.payload)
		if err != nil {
			return fmt.Errorf("%s: %w", frame.cmd, err)
		}
		if len(reply) == 0 || reply[0] != tkeyclient.StatusOK {
			return fmt.Errorf("%s: device rejected the prehash", frame.cmd)
		}
	}
	return nil
}

// sign authorizes one signature in the regular device app.
func (s *signer) sign(digest [prehashSize]byte) ([]byte, error) {
	if err := s.loadPrehash(digest); err != nil {
		return nil, err
	}
	log.Print("Touch the TKey when the LED flashes green")
	reply, err := s.exchange(command{0x07, tkeyclient.CmdLen1}, command{0x08, tkeyclient.CmdLen128}, nil)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if len(reply) < 1+signatureSize || reply[0] != tkeyclient.StatusOK {
		return nil, errors.New("device rejected signing or touch timed out")
	}
	return reply[1 : 1+signatureSize], nil
}

// measureSigning uses one touch to time multiple signings of the same prehash.
func (s *signer) measureSigning(digest [prehashSize]byte, repetitions byte) ([]byte, []time.Duration, error) {
	if err := s.loadPrehash(digest); err != nil {
		return nil, nil, err
	}
	log.Print("Touch the TKey to start the signing measurements")
	if err := s.send(command{0x07, tkeyclient.CmdLen4}, []byte{repetitions}); err != nil {
		return nil, nil, err
	}
	samples := make([]time.Duration, 0, repetitions)
	var signature []byte
	for trial := byte(0); trial < repetitions; trial++ {
		reply, elapsed, err := s.timedReply(command{0x08, tkeyclient.CmdLen128})
		if err != nil {
			return nil, nil, fmt.Errorf("signing trial %d: %w", trial+1, err)
		}
		if len(reply) < 1+signatureSize || reply[0] != tkeyclient.StatusOK {
			return nil, nil, fmt.Errorf("signing trial %d failed", trial+1)
		}
		current := reply[1 : 1+signatureSize]
		if signature == nil {
			signature = bytes.Clone(current)
		} else if !bytes.Equal(signature, current) {
			return nil, nil, errors.New("repeated signings returned different signatures")
		}
		samples = append(samples, elapsed)
	}
	return signature, samples, nil
}

// printElapsed reports host measurements in seconds.
func printElapsed(label string, elapsed time.Duration) {
	fmt.Printf("%s: %.2f s\n", label, elapsed.Seconds())
}

// printSamples reports individual values and the mean and median.
func printSamples(samples []time.Duration) {
	var total time.Duration
	for i, sample := range samples {
		printElapsed(fmt.Sprintf("Signing %d [host clock]", i+1), sample)
		total += sample
	}
	slices.Sort(samples)
	mid := len(samples) / 2
	median := (samples[(len(samples)-1)/2] + samples[mid]) / 2
	printElapsed("Signing mean [host clock]", total/time.Duration(len(samples)))
	printElapsed("Signing median [host clock]", median)
}

// timings reads the two cycle counters from a measurement build.
func (s *signer) timings() error {
	reply, err := s.exchange(command{0x0d, tkeyclient.CmdLen1}, command{0x0e, tkeyclient.CmdLen32}, nil)
	if err != nil {
		return fmt.Errorf("read cycle counts from measurement app: %w", err)
	}
	if len(reply) < 8 {
		return errors.New("short timing response")
	}
	fmt.Printf("Key generation (including KMAC256): %d cycles\n", binary.LittleEndian.Uint32(reply[:4]))
	fmt.Printf("Signing: %d cycles\n", binary.LittleEndian.Uint32(reply[4:8]))
	return nil
}

// prehash streams the original bytes into SHAKE256.
func prehash(in io.Reader) ([prehashSize]byte, error) {
	var digest [prehashSize]byte
	hash := sha3.NewSHAKE256()
	if _, err := io.Copy(hash, in); err != nil {
		return digest, err
	}
	_, err := io.ReadFull(hash, digest[:])
	return digest, err
}

// writeNew creates an output file without replacing an earlier result.
func writeNew(path string, value []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(value)
	return errors.Join(writeErr, file.Close())
}

// savePublicKey accepts an existing output only when it holds the same key.
func savePublicKey(path string, key []byte) error {
	err := writeNew(path, key)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(existing, key) {
		return fmt.Errorf("%s contains a different public key", path)
	}
	return nil
}

// signerUSS adds the optional raw user USS to the fixed signing prefix.
func signerUSS(userUSS []byte) []byte {
	return append([]byte(signerUSSPrefix), userUSS...)
}

// run loads the app when needed and exports a key or signs one input.
func run(port, app, keyPath, inputPath, signaturePath string, showTimings bool, repetitions byte, requireLoader bool, ussFile string) error {
	var digest [prehashSize]byte
	if inputPath != "" {
		input, err := os.Open(inputPath)
		if err != nil {
			return err
		}
		digest, err = prehash(input)
		if err := errors.Join(err, input.Close()); err != nil {
			return err
		}
	}
	tkeyclient.SilenceLogging()
	device := tkeyclient.New()
	if err := device.Connect(port, tkeyclient.NoRemoteClose()); err != nil {
		return fmt.Errorf("open TKey: %w", err)
	}
	defer device.Close()

	loader, err := device.FirmwareActive()
	if err != nil {
		return fmt.Errorf("probe TKey ROM firmware: %w", err)
	}
	if requireLoader && !loader {
		return errors.New("TKey is already running an app; unplug and reconnect it before loading")
	}
	if loader {
		var userUSS []byte
		switch ussFile {
		case "":
		case "-":
			userUSS, err = io.ReadAll(os.Stdin)
		default:
			userUSS, err = os.ReadFile(ussFile)
		}
		if err != nil {
			clear(userUSS)
			return fmt.Errorf("read USS: %w", err)
		}
		uss := signerUSS(userUSS)
		clear(userUSS)
		err = device.LoadAppFromFile(app, uss)
		clear(uss)
		if err != nil {
			return fmt.Errorf("load Ed448ph device app: %w", err)
		}
	}
	device.SetReadTimeoutNoErr(60)
	s := signer{device: device}
	appName := "tk1 e448"
	if showTimings {
		appName = "tk1 e44m"
	}
	key, err := s.publicKey(appName)
	if err != nil {
		return err
	}
	if err := savePublicKey(keyPath, key); err != nil {
		return err
	}
	if inputPath == "" {
		fmt.Printf("TKey public key confirmed at %s\n", keyPath)
		return nil
	}
	var signature []byte
	var samples []time.Duration
	if showTimings {
		signature, samples, err = s.measureSigning(digest, repetitions)
	} else {
		signature, err = s.sign(digest)
	}
	if err != nil {
		return err
	}
	if err := writeNew(signaturePath, signature); err != nil {
		return err
	}
	if showTimings {
		printElapsed("Key generation [host clock]", s.keygenElapsed)
		printSamples(samples)
		return s.timings()
	}
	return nil
}

func main() {
	port := flag.String("port", "", "TKey serial port")
	app := flag.String("app", "build/tkey-ed448-signer.bin", "device app binary")
	key := flag.String("public-key", "ed448-public.key", "raw public key output")
	sig := flag.String("signature", "", "raw signature output (default: INPUT.sig)")
	measure := flag.Bool("timings", false, "load the measurement app and report cycle counts")
	repetitions := flag.Int("repetitions", 7, "number of signings with -timings (1–32)")
	publicOnly := flag.Bool("public-key-only", false, "export the public key without signing")
	requireLoader := flag.Bool("require-loader", false, "require the TKey to be in loader mode before loading the app")
	ussFile := flag.String("uss-file", "", "append raw USS bytes at app load (FILE or - for stdin)")
	flag.Parse()
	if *measure && (*repetitions < 1 || *repetitions > 32) {
		log.Fatal("-repetitions must be between 1 and 32")
	}
	if (*publicOnly && (flag.NArg() != 0 || *sig != "" || *measure)) || (!*publicOnly && flag.NArg() != 1) {
		fmt.Fprintln(os.Stderr, "usage: tkey-ed448-sign [options] INPUT | -public-key-only")
		os.Exit(2)
	}
	input := flag.Arg(0)
	if !*publicOnly && *sig == "" {
		*sig = input + ".sig"
	}
	if *measure && *app == "build/tkey-ed448-signer.bin" {
		*app = "build/tkey-ed448-signer-measure.bin"
	}
	if err := run(*port, *app, *key, input, *sig, *measure, byte(*repetitions), *requireLoader, *ussFile); err != nil {
		log.Fatal(err)
	}
}
