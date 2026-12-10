// SPDX-FileCopyrightText: 2022 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

#include <monocypher/monocypher-ed25519.h> // SHA-512 for the ROM hash command.
#include <monocypher/monocypher.h>
#include <decaf/ed448.h>
#include <stdbool.h>
#include <tkey/assert.h>
#include <tkey/debug.h>
#include <tkey/io.h>
#include <tkey/led.h>
#include <tkey/proto.h>
#include <tkey/tk1_mem.h>
#include <tkey/touch.h>

#include "app_proto.h"
#include "ed448_seed.h"
#include "platform.h"

// clang-format off
static volatile uint32_t *cdi           = (volatile uint32_t *) TK1_MMIO_TK1_CDI_FIRST;
static volatile uint32_t *cpu_mon_ctrl  = (volatile uint32_t *) TK1_MMIO_TK1_CPU_MON_CTRL;
static volatile uint32_t *cpu_mon_first = (volatile uint32_t *) TK1_MMIO_TK1_CPU_MON_FIRST;
static volatile uint32_t *cpu_mon_last  = (volatile uint32_t *) TK1_MMIO_TK1_CPU_MON_LAST;
static volatile uint32_t *app_addr      = (volatile uint32_t *) TK1_MMIO_TK1_APP_ADDR;
static volatile uint32_t *app_size      = (volatile uint32_t *) TK1_MMIO_TK1_APP_SIZE;
static volatile uint32_t *ver		= (volatile uint32_t *) TK1_MMIO_TK1_VERSION;
// clang-format on

// Touch timeout in seconds
#define TOUCH_TIMEOUT 30
#define PREHASH_SIZE 64

#ifdef TKEY_ED448_MEASURE
static volatile uint32_t *const cycle_timer =
    (volatile uint32_t *)TK1_MMIO_TIMER_TIMER;
static volatile uint32_t *const cycle_prescaler =
    (volatile uint32_t *)TK1_MMIO_TIMER_PRESCALER;
static volatile uint32_t *const cycle_control =
    (volatile uint32_t *)TK1_MMIO_TIMER_CTRL;

// Start the TKey countdown timer with one tick per CPU cycle.
static void measure_start(void) {
    *cycle_prescaler = 1;
    *cycle_timer = UINT32_MAX;
    *cycle_control = 1u << TK1_MMIO_TIMER_CTRL_START_BIT;
}

// Read elapsed cycles before stopping the timer.
static uint32_t measure_stop(void) {
    const uint32_t remaining = *cycle_timer;
    *cycle_control = 1u << TK1_MMIO_TIMER_CTRL_STOP_BIT;
    return UINT32_MAX - remaining;
}

// Encode the counters in transport byte order.
static void store_le32(uint8_t *output, uint32_t value) {
    for (size_t i = 0; i < 4; i++) {
        output[i] = (uint8_t)(value >> (8 * i));
    }
}
#endif

const uint8_t app_name0[4] = "tk1 ";
#ifdef TKEY_ED448_MEASURE
const uint8_t app_name1[4] = "e44m";
const uint32_t app_version = 0x00000002;
#else
const uint8_t app_name1[4] = "e448";
const uint32_t app_version = 0x00000001;
#endif

enum state {
	STATE_STARTED,
	STATE_LOADING,
	STATE_SIGNING,
	STATE_FAILED,
};

// Context for the loading of a message
struct context {
	decaf_eddsa_448_keypair_t keypair;
	uint8_t pubkey[DECAF_EDDSA_448_PUBLIC_BYTES];
	uint8_t prehash[PREHASH_SIZE];
#ifdef TKEY_ED448_MEASURE
	bool key_ready;
	uint32_t keygen_cycles;
	uint32_t signing_cycles;
#endif
};

// Incoming packet from client
struct packet {
	struct frame_header hdr;      // Framing Protocol header
	uint8_t cmd[CMDLEN_MAXBYTES]; // Application level protocol
};

static enum state started_commands(enum state state, struct context *ctx,
				   struct packet pkt);
static enum state loading_commands(enum state state, struct context *ctx,
				   struct packet pkt);
static enum state signing_commands(enum state state, struct context *ctx,
				   struct packet pkt);
static int read_command(struct frame_header *hdr, uint8_t *cmd);
static void wipe_context(struct context *ctx);

#ifdef TKEY_ED448_MEASURE
// Derive the application key from CDI and erase temporary key material.
static inline void derive_device_key(struct context *ctx)
{
	// Serialize the CDI's eight little-endian MMIO words explicitly.
	uint8_t cdi_bytes[CDI_BYTES];
	uint8_t seed[ED448_SEED_BYTES];
	for (size_t i = 0; i < CDI_BYTES / 4; i++) {
		const uint32_t word = cdi[i];
		for (size_t j = 0; j < 4; j++) {
			cdi_bytes[4 * i + j] = (uint8_t)(word >> (8 * j));
		}
	}
#ifdef TKEY_ED448_MEASURE
    measure_start();
#endif
	ed448_seed_from_cdi(seed, cdi_bytes);
	decaf_ed448_derive_keypair(ctx->keypair, seed);
	decaf_ed448_keypair_extract_public_key(ctx->pubkey, ctx->keypair);
#ifdef TKEY_ED448_MEASURE
    ctx->keygen_cycles = measure_stop();
#endif
	decaf_bzero(seed, sizeof(seed));
	decaf_bzero(cdi_bytes, sizeof(cdi_bytes));
}

#endif

static void wipe_context(struct context *ctx)
{
	decaf_bzero(ctx->prehash, sizeof(ctx->prehash));
}

// started_commands() allows only these commands:
//
// - CMD_FW_PROBE
// - CMD_GET_NAMEVERSION
// - CMD_GET_FIRMWARE_HASH
// - CMD_GET_PUBKEY
// - CMD_SET_SIZE
//
// Anything else sent leads to state 'failed'.
//
// Arguments: the current state, the context and the incoming command.
// Returns: The new state.
static enum state started_commands(enum state state, struct context *ctx,
				   struct packet pkt)
{
	uint8_t rsp[CMDLEN_MAXBYTES] = {0}; // Response
	size_t rsp_left =
	    CMDLEN_MAXBYTES; // How many bytes left in response buf

	debug_puts("started_commands, command: ");
	debug_putinthex(pkt.cmd[0]);
	debug_lf();

	// Smallest possible payload length (cmd) is 1 byte.
	switch (pkt.cmd[0]) {
	case CMD_FW_PROBE:
		// Firmware probe. Allowed in this protocol state.
		// State unchanged.
		break;

	case CMD_GET_NAMEVERSION:
		debug_puts("CMD_GET_NAMEVERSION\n");
		if (pkt.hdr.len != 1) {
			// Bad length
			state = STATE_FAILED;
			break;
		}

		memcpy_s(rsp, rsp_left, app_name0, sizeof(app_name0));
		rsp_left -= sizeof(app_name0);

		memcpy_s(&rsp[4], rsp_left, app_name1, sizeof(app_name1));
		rsp_left -= sizeof(app_name1);

		memcpy_s(&rsp[8], rsp_left, &app_version, sizeof(app_version));

		appreply(pkt.hdr, RSP_GET_NAMEVERSION, rsp);

		// state unchanged
		break;

	case CMD_GET_FIRMWARE_HASH: {
		uint32_t fw_len = 0;

		debug_puts("APP_CMD_GET_FIRMWARE_HASH\n");
		if (pkt.hdr.len != 32) {
			rsp[0] = STATUS_BAD;
			appreply(pkt.hdr, RSP_GET_FIRMWARE_HASH, rsp);

			state = STATE_FAILED;
			break;
		}

		fw_len = pkt.cmd[1] + (pkt.cmd[2] << 8) + (pkt.cmd[3] << 16) +
			 (pkt.cmd[4] << 24);

		if (fw_len == 0 || fw_len > 8192) {
			debug_puts("FW size must be > 0 and <= 8192\n");
			rsp[0] = STATUS_BAD;
			appreply(pkt.hdr, RSP_GET_FIRMWARE_HASH, rsp);

			state = STATE_FAILED;
			break;
		}

		rsp[0] = STATUS_OK;
		crypto_sha512(&rsp[1], (void *)TK1_ROM_BASE, fw_len);
		appreply(pkt.hdr, RSP_GET_FIRMWARE_HASH, rsp);

		// state unchanged
		break;
	}

	case CMD_GET_PUBKEY:
#ifdef TKEY_ED448_MEASURE
        if (!ctx->key_ready) {
            appreply_nok(pkt.hdr);
            return STATE_STARTED;
        }
#endif
		debug_puts("CMD_GET_PUBKEY\n");
		if (pkt.hdr.len != 1) {
			// Bad length
			state = STATE_FAILED;
			break;
		}

		memcpy_s(rsp, CMDLEN_MAXBYTES, ctx->pubkey,
			 sizeof(ctx->pubkey));
		appreply(pkt.hdr, RSP_GET_PUBKEY, rsp);
		// state unchanged
		break;

#ifdef TKEY_ED448_MEASURE
    case CMD_MEASURE_KEYGEN:
        if (pkt.hdr.len != 1) {
            return STATE_FAILED;
        }
        appreply(pkt.hdr, RSP_OPERATION_START, rsp);
        derive_device_key(ctx);
        ctx->key_ready = true;
        appreply(pkt.hdr, RSP_MEASURE_KEYGEN, rsp);
        break;

    case CMD_GET_TIMINGS:
        if (pkt.hdr.len != 1) {
            return STATE_FAILED;
        }
        store_le32(rsp, ctx->keygen_cycles);
        store_le32(rsp + 4, ctx->signing_cycles);
        appreply(pkt.hdr, RSP_GET_TIMINGS, rsp);
        break;
#endif

	case CMD_SET_SIZE: {
#ifdef TKEY_ED448_MEASURE
        if (!ctx->key_ready) {
            appreply_nok(pkt.hdr);
            return STATE_STARTED;
        }
#endif
		uint32_t local_message_size = 0;

		debug_puts("CMD_SET_SIZE\n");
		// Bad length
		if (pkt.hdr.len != 32) {
			rsp[0] = STATUS_BAD;
			appreply(pkt.hdr, RSP_SET_SIZE, rsp);

			state = STATE_FAILED;
			break;
		}

		// cmd[1..4] contains the size.
		local_message_size = (uint32_t)pkt.cmd[1] |
		                     ((uint32_t)pkt.cmd[2] << 8) |
		                     ((uint32_t)pkt.cmd[3] << 16) |
		                     ((uint32_t)pkt.cmd[4] << 24);
		if (local_message_size != PREHASH_SIZE) {
			rsp[0] = STATUS_BAD;
			appreply(pkt.hdr, RSP_SET_SIZE, rsp);
			wipe_context(ctx);
			return STATE_STARTED;
		}

		rsp[0] = STATUS_OK;
		appreply(pkt.hdr, RSP_SET_SIZE, rsp);

		state = STATE_LOADING;
		break;
	}

	default:
		debug_puts("Got unknown initial command: 0x");
		debug_puthex(pkt.cmd[0]);
		debug_lf();

		state = STATE_FAILED;
		break;
	}

	return state;
}

// loading_commands() allows only these commands:
//
// - CMD_LOAD_DATA
//
// Anything else sent leads to state 'failed'.
//
// Arguments: the current state, the context and the incoming command.
// Returns: The new state.
static enum state loading_commands(enum state state, struct context *ctx,
				   struct packet pkt)
{
	uint8_t rsp[CMDLEN_MAXBYTES] = {0}; // Response

	switch (pkt.cmd[0]) {
	case CMD_LOAD_DATA: {
		debug_puts("CMD_LOAD_DATA\n");

		// Bad length
		if (pkt.hdr.len != CMDLEN_MAXBYTES) {
			rsp[0] = STATUS_BAD;
			appreply(pkt.hdr, RSP_LOAD_DATA, rsp);

			state = STATE_FAILED;
			break;
		}

		// The transport fills the remainder of the frame with zero bytes.
		for (size_t i = 1 + PREHASH_SIZE; i < sizeof(pkt.cmd); i++) {
			if (pkt.cmd[i] != 0) {
				rsp[0] = STATUS_BAD;
				appreply(pkt.hdr, RSP_LOAD_DATA, rsp);
				wipe_context(ctx);
				return STATE_STARTED;
			}
		}
		memcpy(ctx->prehash, pkt.cmd + 1, sizeof(ctx->prehash));
		rsp[0] = STATUS_OK;
		appreply(pkt.hdr, RSP_LOAD_DATA, rsp);
		return STATE_SIGNING;
	}

	default:
		debug_puts("Got unknown loading command: 0x");
		debug_puthex(pkt.cmd[0]);
		debug_lf();

		state = STATE_FAILED;
		break;
	}

	return state;
}

// signing_commands() allows only these commands:
//
// - CMD_GET_SIG
//
// Anything else sent leads to state 'failed'.
//
// Arguments: the current state, the context, the incoming command
// packet, and the secret key.
//
// Returns: The new state.
static enum state signing_commands(enum state state, struct context *ctx,
				   struct packet pkt)
{
	uint8_t rsp[CMDLEN_MAXBYTES] = {0}; // Response
	uint8_t signature[DECAF_EDDSA_448_SIGNATURE_BYTES] = {0};

	switch (pkt.cmd[0]) {
	case CMD_GET_SIG:
		debug_puts("CMD_GET_SIG\n");
#ifdef TKEY_ED448_MEASURE
        const uint8_t repetitions = pkt.cmd[1];
        if (pkt.hdr.len != 4 || repetitions == 0 || repetitions > 32) {
#else
		if (pkt.hdr.len != 1) {
#endif
			// Bad length
			state = STATE_FAILED;
			break;
		}

#ifndef TKEY_SIGNER_APP_NO_TOUCH
		if (!touch_wait(LED_GREEN, TOUCH_TIMEOUT)) {
			rsp[0] = STATUS_BAD;
			appreply(pkt.hdr, RSP_GET_SIG, rsp);
			wipe_context(ctx);

			state = STATE_STARTED;
			break;
		}
#endif
		debug_puts("Touched, now let's sign\n");

		// All loaded, device touched, let's sign the message
#ifdef TKEY_ED448_MEASURE
        for (uint8_t trial = 0; trial < repetitions; trial++) {
            memset(rsp, 0, sizeof(rsp));
            appreply(pkt.hdr, RSP_OPERATION_START, rsp);
            measure_start();
#endif
		decaf_ed448_keypair_sign(signature, ctx->keypair, ctx->prehash,
		                           sizeof(ctx->prehash), 1, NULL, 0);
#ifdef TKEY_ED448_MEASURE
        ctx->signing_cycles = measure_stop();
#endif

		debug_puts("Sending signature!\n");
		memcpy_s(rsp + 1, CMDLEN_MAXBYTES, signature,
			 sizeof(signature));
		appreply(pkt.hdr, RSP_GET_SIG, rsp);
#ifdef TKEY_ED448_MEASURE
        }
#endif

		// Forget signature and most of context
		crypto_wipe(signature, sizeof(signature));
		wipe_context(ctx);

		state = STATE_STARTED;
		break;

	default:
		debug_puts("Got unknown signing command: 0x");
		debug_puthex(pkt.cmd[0]);
		debug_lf();

		state = STATE_FAILED;
		break;
	}

	return state;
}

// read_command takes a frame header and a command to fill in after
// parsing. It returns 0 on success.
static int read_command(struct frame_header *hdr, uint8_t *cmd)
{
	uint8_t in = 0;
	uint8_t available = 0;
	enum ioend endpoint = IO_NONE;

	memset(hdr, 0, sizeof(struct frame_header));
	memset(cmd, 0, CMDLEN_MAXBYTES);

	if (*ver >= CASTORVERSION) {
		if (readselect(IO_CDC, &endpoint, &available) < 0) {
			debug_puts("readselect errror");
			return -1;
		}

		if (read(IO_CDC, &in, 1, 1) < 0) {
			return -1;
		}
	} else {
		if (uart_read(&in, 1, 1) < 0) {
			return -1;
		}
	}

	if (parseframe(in, hdr) == -1) {
		debug_puts("Couldn't parse header\n");
		return -1;
	}

	if (*ver >= CASTORVERSION) {
		for (uint8_t n = 0; n < hdr->len;) {
			if (readselect(IO_CDC, &endpoint, &available) < 0) {
				debug_puts("readselect errror");
				return -1;
			}

			// Read as much as is available of what we expect from
			// the frame.
			available = available > hdr->len ? hdr->len : available;

			debug_puts("reading ");
			debug_putinthex(available);
			debug_lf();

			int nbytes = read(IO_CDC, &cmd[n], CMDLEN_MAXBYTES - n,
					  available);
			if (nbytes < 0) {
				debug_puts("read: buffer overrun\n");

				return -1;
			}

			n += nbytes;
		}
	} else {
		if (uart_read(cmd, CMDLEN_MAXBYTES, hdr->len) < 0) {
			return -1;
		}
	}

	// Well-behaved apps are supposed to check for a client
	// attempting to probe for firmware. In that case destination
	// is firmware and we just reply NOK, discarding all bytes
	// already read.
	if (hdr->endpoint == DST_FW) {
		appreply_nok(*hdr);
		debug_puts("Responded NOK to message meant for fw\n");
		cmd[0] = CMD_FW_PROBE;

		return 0;
	}

	// Is it for us? If not, return error after having discarded
	// all bytes.
	if (hdr->endpoint != DST_SW) {
		debug_puts("Message not meant for app. endpoint was 0x");
		debug_puthex(hdr->endpoint);
		debug_lf();

		return -1;
	}

	return 0;
}

int main(void)
{
	struct context ctx = {0};
	enum state state = STATE_STARTED;
	struct packet pkt = {0};

	// Use Execution Monitor on RAM after app
	*cpu_mon_first = *app_addr + *app_size;
	*cpu_mon_last = TK1_RAM_BASE + TK1_RAM_SIZE;
	*cpu_mon_ctrl = 1;

	led_set(LED_BLUE);

	if (*ver >= CASTORVERSION) {
#ifdef TKEY_DEBUG
		config_endpoints(IO_CDC | IO_DEBUG);
#else
		config_endpoints(IO_CDC);
#endif
	}

#ifndef TKEY_ED448_MEASURE
	// Serialize the CDI's eight little-endian MMIO words explicitly.
	uint8_t cdi_bytes[CDI_BYTES];
	uint8_t seed[ED448_SEED_BYTES];
	for (size_t i = 0; i < CDI_BYTES / 4; i++) {
		const uint32_t word = cdi[i];
		for (size_t j = 0; j < 4; j++) {
			cdi_bytes[4 * i + j] = (uint8_t)(word >> (8 * j));
		}
	}
	ed448_seed_from_cdi(seed, cdi_bytes);
	decaf_ed448_derive_keypair(ctx.keypair, seed);
	decaf_ed448_keypair_extract_public_key(ctx.pubkey, ctx.keypair);
	decaf_bzero(seed, sizeof(seed));
	decaf_bzero(cdi_bytes, sizeof(cdi_bytes));
#endif

	for (;;) {
		debug_puts("parser state: ");
		debug_putinthex(state);
		debug_lf();

		if (read_command(&pkt.hdr, pkt.cmd) != 0) {
			debug_puts("read_command returned != 0!\n");
			state = STATE_FAILED;
		}
		if (state == STATE_FAILED) {
			wipe_context(&ctx);
		}

		switch (state) {
		case STATE_STARTED:
			state = started_commands(state, &ctx, pkt);
			break;

		case STATE_LOADING:
			state = loading_commands(state, &ctx, pkt);
			break;

		case STATE_SIGNING:
			state = signing_commands(state, &ctx, pkt);
			break;

		case STATE_FAILED:
			// fallthrough

		default:
			debug_puts("parser state 0x");
			debug_puthex(state);
			debug_lf();
			assert(1 == 2);
			break; // Not reached
		}
	}
}
