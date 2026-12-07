/* T1.2 by-hand filter for CVE-2020-10063 (CoAP option parsing).
 *
 * Models a filter hotpatch installed at the entry of coap_packet_parse().
 * The real, UNMODIFIED vulnerable parser is linked from
 * benchmark/CVE-2020-10063/vuln.c and runs only when the filter says PASS.
 *
 * Crash-free condition at the crash site (vuln.c:132,152,162,165,166,190 --
 * the `*opt_len += ...`, `*opt_delta += delta`, `*pos += len` u16 adds):
 * none of the running sums opt_len, opt_delta, pos overflows u16 while
 * walking the option stream.
 *
 * A pure filter at FUNCTION ENTRY cannot see those mid-loop sums, so it must
 * REPLAY the option walk over a copy of the packet, accumulating the same
 * sums with overflow-checked adds and DROP-ing the first time one would wrap.
 * This is faithful but large -- essentially the whole parser -- which is the
 * point: the small per-option check lives INSIDE the loop (see notes.md /
 * the json patch_points), so the natural patch point is the loop header, not
 * the function entry. The filter PASSes anything it cannot prove will
 * overflow and lets the original's own error handling run.
 *
 * Usage: coap_filters [--timeout S] --filter full <input-file>
 * Exit: 0 = accepted, 2 = blocked/rejected, 1 = usage/IO, 124 = watchdog.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include "../../benchmark/CVE-2020-10063/entry.h"
#include "filter_abi.h"

#define EINVAL 22
#define COAP_OPTION_NO_EXT 12
#define COAP_MARKER        0xFF
#define BASIC_HEADER_SIZE  4
#define COAP_OPTION_EXT_13  13
#define COAP_OPTION_EXT_14  14
#define COAP_OPTION_EXT_15  15
#define COAP_OPTION_EXT_269 269
#define OPT_NUM 16

extern int coap_packet_parse(struct coap_packet *cpkt, u8_t *data, u16_t len,
			     struct coap_option *options, u8_t opt_num);

static int add_ov(u16_t a, u16_t b, u16_t *r)
{
	return __builtin_add_overflow(a, b, r);
}

/* Decode one extended delta/length field exactly as decode_delta() does.
 * Returns 0 on success (and advances *cur, sets *hdr_len, *out), -1 if the
 * field runs past the packet (filter cannot decide -> caller PASSes), or
 * -2 for the reserved EXT_15 (original rejects it -> PASS). */
static int ext_decode(const u8_t *data, u16_t len, u16_t *cur,
		      u16_t nibble, u16_t *out, u16_t *hdr_len)
{
	if (nibble == COAP_OPTION_EXT_13) {
		if (*cur + 1 > len) return -1;
		*out = (u16_t)(data[*cur] + COAP_OPTION_EXT_13);
		*cur = (u16_t)(*cur + 1);
		*hdr_len = 1U;
		return 0;
	} else if (nibble == COAP_OPTION_EXT_14) {
		if (*cur + 2 > len) return -1;
		{
			u16_t v = (u16_t)((data[*cur] << 8) | data[*cur + 1]);
			*out = (u16_t)(v + COAP_OPTION_EXT_269);
		}
		*cur = (u16_t)(*cur + 2);
		*hdr_len = 2U;
		return 0;
	} else if (nibble == COAP_OPTION_EXT_15) {
		return -2;
	}
	*out = nibble;
	*hdr_len = 0U;
	return 0;
}

/* Full entry filter: replay the option walk with overflow-checked sums. */
static uint64_t filter_full(const u8_t *data, u16_t len)
{
	u16_t hdr, offset, opt_len, opt_delta, pos;
	u8_t tkl;

	if (len < BASIC_HEADER_SIZE) return set_return(FILTER_PASS, 0);
	tkl = data[0] & 0x0f;
	if (tkl > 8) return set_return(FILTER_PASS, 0);
	hdr = (u16_t)(BASIC_HEADER_SIZE + tkl);
	if (hdr > len) return set_return(FILTER_PASS, 0);
	if (hdr == len) return set_return(FILTER_PASS, 0); /* no options */

	offset = hdr;
	opt_len = 0U;
	opt_delta = 0U;
	pos = offset;

	for (;;) {
		u16_t cur, delta, optlen, hlen, dummy;
		u8_t opt;
		int ret;

		if (pos >= len) return set_return(FILTER_PASS, 0);
		opt = data[pos];
		cur = (u16_t)(pos + 1);

		if (add_ov(opt_len, 1U, &opt_len)) {
			return set_return(FILTER_DROP, (uint32_t)-EINVAL);
		}
		if (opt == COAP_MARKER) {
			return set_return(FILTER_PASS, 0); /* original ends here */
		}

		delta = (u16_t)((opt & 0xF0) >> 4);
		optlen = (u16_t)(opt & 0x0F);

		if (delta > COAP_OPTION_NO_EXT) {
			ret = ext_decode(data, len, &cur, delta, &delta, &hlen);
			if (ret == -1 || ret == -2) return set_return(FILTER_PASS, 0);
			if (add_ov(opt_len, hlen, &opt_len)) {
				return set_return(FILTER_DROP, (uint32_t)-EINVAL);
			}
		}
		if (optlen > COAP_OPTION_NO_EXT) {
			ret = ext_decode(data, len, &cur, optlen, &optlen, &hlen);
			if (ret == -1 || ret == -2) return set_return(FILTER_PASS, 0);
			if (add_ov(opt_len, hlen, &opt_len)) {
				return set_return(FILTER_DROP, (uint32_t)-EINVAL);
			}
		}
		if (add_ov(opt_delta, delta, &opt_delta) ||
		    add_ov(opt_len, optlen, &opt_len)) {
			return set_return(FILTER_DROP, (uint32_t)-EINVAL);
		}

		/* advance past this option's value (the `*pos += len` add) */
		pos = cur;
		if (add_ov(pos, optlen, &dummy)) {
			return set_return(FILTER_DROP, (uint32_t)-EINVAL);
		}
		pos = dummy;
		if (pos > len) return set_return(FILTER_PASS, 0); /* original -EINVAL */
	}
}

static void on_alarm(int sig)
{
	(void)sig;
	const char msg[] = "WATCHDOG: parser did not terminate (DoS)\n";
	ssize_t w = write(2, msg, sizeof(msg) - 1);
	(void)w;
	_exit(124);
}

int main(int argc, char **argv)
{
	unsigned timeout = 0;
	const char *name = NULL;
	int argi = 1;

	if (argc >= 3 && strcmp(argv[argi], "--timeout") == 0) {
		timeout = (unsigned)strtoul(argv[argi + 1], NULL, 10);
		argi += 2;
	}
	if (argc - argi == 3 && strcmp(argv[argi], "--filter") == 0) {
		name = argv[argi + 1];
		argi += 2;
	}
	if (!name || argc - argi != 1) {
		fprintf(stderr,
			"usage: %s [--timeout S] --filter full <input-file>\n",
			argv[0]);
		return 1;
	}

	FILE *f = fopen(argv[argi], "rb");
	if (!f) { perror("fopen"); return 1; }
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	if (n < 0 || n > 0xFFFF) {
		fclose(f); fprintf(stderr, "input must be 0..65535 bytes\n"); return 1;
	}
	u8_t *data = (u8_t *)malloc((size_t)n ? (size_t)n : 1);
	if (!data) { fclose(f); return 1; }
	if (n > 0 && fread(data, 1, (size_t)n, f) != (size_t)n) {
		fclose(f); free(data); return 1;
	}
	fclose(f);

	if (timeout) { signal(SIGALRM, on_alarm); alarm(timeout); }

	uint64_t r;
	if (strcmp(name, "full") == 0) r = filter_full(data, (u16_t)n);
	else { fprintf(stderr, "unknown filter %s\n", name); free(data); return 1; }

	if (filter_op(r) == FILTER_DROP) {
		printf("FILTER=%s op=DROP rc=%d (blocked)\n", name, filter_rc(r));
		free(data);
		return 2;
	}

	struct coap_packet cpkt;
	struct coap_option options[OPT_NUM];
	int rc = coap_packet_parse(&cpkt, data, (u16_t)n, options, OPT_NUM);
	printf("FILTER=%s op=PASS -> parse rc=%d\n", name, rc);
	free(data);
	return rc == 0 ? 0 : 2;
}
