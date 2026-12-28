package main

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/tillitis/tkeyclient"
)

type testFrame struct {
	request  command
	response command
	data     []byte
	reply    []byte
}

type script struct {
	t      *testing.T
	frames []testFrame
	id     int
}

func (s *script) Write(frame []byte) error {
	s.t.Helper()
	if len(s.frames) == 0 {
		s.t.Fatal("unexpected write")
	}
	step := s.frames[0]
	s.id = (s.id + 1) & 3
	expected, err := tkeyclient.NewFrameBuf(step.request, s.id)
	if err != nil {
		return err
	}
	copy(expected[2:], step.data)
	if !bytes.Equal(frame, expected) {
		s.t.Fatalf("unexpected request %x, expected %x", frame, expected)
	}
	return nil
}

func (s *script) ReadFrame(cmd tkeyclient.Cmd, id int) ([]byte, tkeyclient.FramingHdr, error) {
	s.t.Helper()
	step := s.frames[0]
	if cmd.Code() != step.response.code || cmd.CmdLen() != step.response.size ||
		id != s.id {
		s.t.Fatalf("wrong expected response %v for id %d", cmd, id)
	}
	s.frames = s.frames[1:]
	return append([]byte{0, step.response.code}, step.reply...), tkeyclient.FramingHdr{}, nil
}

func TestEd448phExchange(t *testing.T) {
	digest, err := prehash(bytes.NewReader([]byte("abc")))
	if err != nil {
		t.Fatal(err)
	}
	expectedDigest, err := hex.DecodeString("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4")
	if err != nil || !bytes.Equal(digest[:], expectedDigest) {
		t.Fatalf("unexpected prehash %x (%v)", digest, err)
	}

	key := bytes.Repeat([]byte{0x42}, publicKeySize)
	signature := bytes.Repeat([]byte{0x55}, signatureSize)
	device := &script{t: t, frames: []testFrame{
		{command{0x01, tkeyclient.CmdLen1}, command{0x02, tkeyclient.CmdLen128}, nil, key},
		{command{0x03, tkeyclient.CmdLen32}, command{0x04, tkeyclient.CmdLen4}, []byte{64, 0, 0, 0}, []byte{0}},
		{command{0x05, tkeyclient.CmdLen128}, command{0x06, tkeyclient.CmdLen4}, expectedDigest, []byte{0}},
		{command{0x07, tkeyclient.CmdLen1}, command{0x08, tkeyclient.CmdLen128}, nil, append([]byte{0}, signature...)},
	}}
	// The separate identity check is tested below.
	s := signer{device: device}
	response, err := s.exchange(command{0x01, tkeyclient.CmdLen1}, command{0x02, tkeyclient.CmdLen128}, nil)
	if err != nil || !bytes.Equal(response, key) {
		t.Fatalf("get key = %x, %v", response, err)
	}
	actual, err := s.sign(digest)
	if err != nil || !bytes.Equal(actual, signature) || len(device.frames) != 0 {
		t.Fatalf("sign = %x, %v; %d frames left", actual, err, len(device.frames))
	}
}

func TestMeasurementFrames(t *testing.T) {
	identity := append([]byte("tk1 e44m"), 2, 0, 0, 0)
	key := bytes.Repeat([]byte{0x42}, publicKeySize)
	signature := bytes.Repeat([]byte{0x55}, signatureSize)
	done := append([]byte{tkeyclient.StatusOK}, signature...)
	var digest [prehashSize]byte
	digest[63] = 0xff
	device := &script{t: t, frames: []testFrame{
		{command{0x09, tkeyclient.CmdLen1}, command{0x0a, tkeyclient.CmdLen32}, nil, identity},
		{command{0x0f, tkeyclient.CmdLen1}, command{0x10, tkeyclient.CmdLen128}, nil, nil},
		{command{}, command{0x11, tkeyclient.CmdLen128}, nil, nil},
		{command{0x01, tkeyclient.CmdLen1}, command{0x02, tkeyclient.CmdLen128}, nil, key},
		{command{0x03, tkeyclient.CmdLen32}, command{0x04, tkeyclient.CmdLen4}, []byte{64, 0, 0, 0}, []byte{0}},
		{command{0x05, tkeyclient.CmdLen128}, command{0x06, tkeyclient.CmdLen4}, digest[:], []byte{0}},
		{command{0x07, tkeyclient.CmdLen4}, command{0x10, tkeyclient.CmdLen128}, []byte{2}, nil},
		{command{}, command{0x08, tkeyclient.CmdLen128}, nil, done},
		{command{}, command{0x10, tkeyclient.CmdLen128}, nil, nil},
		{command{}, command{0x08, tkeyclient.CmdLen128}, nil, done},
	}}
	s := signer{device: device}
	actualKey, err := s.publicKey("tk1 e44m")
	if err != nil || !bytes.Equal(actualKey, key) {
		t.Fatalf("get measurement key = %x, %v", actualKey, err)
	}
	actualSig, samples, err := s.measureSigning(digest, 2)
	if err != nil || !bytes.Equal(actualSig, signature) || len(samples) != 2 || len(device.frames) != 0 {
		t.Fatalf("measure sign = %x, %v, %v; %d frames left", actualSig, samples, err, len(device.frames))
	}
}

func TestSignerUSS(t *testing.T) {
	t.Parallel()
	const prefix = "tkey-ed448-signer:v1:ed448ph\x00"
	if got := signerUSS(nil); string(got) != prefix {
		t.Errorf("without user USS: got %q, want %q", got, prefix)
	}
	const userUSS = "user\x00USS\n\xff"
	if got := signerUSS([]byte(userUSS)); string(got) != prefix+userUSS {
		t.Errorf("with user USS: got %q, want %q", got, prefix+userUSS)
	}
}
