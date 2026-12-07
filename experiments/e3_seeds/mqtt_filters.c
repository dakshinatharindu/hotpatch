/* T1.2 by-hand filters for CVE-2020-10062 (MQTT packet-length decode).
 *
 * Models a filter hotpatch installed at the entry of packet_length_decode()
 * -- the same patch point RapidPatch uses for this CVE (its eBPF filter
 * test_cve1.c reads r0 = buf and re-scans the length varint). The real,
 * UNMODIFIED vulnerable function is linked from benchmark/<cve>/vuln.c and
 * runs only when the filter says PASS.
 *
 * Crash-free condition at the crash site (vuln.c:53, the `*length += (...) <<
 * shift` accumulate): at most MQTT_MAX_LENGTH_BYTES (4) length bytes are
 * consumed, AND the decoded length <= MQTT_MAX_PAYLOAD_SIZE (0x0FFFFFFF).
 * With <=4 bytes the maximum value is exactly 0x0FFFFFFF, so the second
 * clause is implied by the first -- see notes.md.
 *
 * Usage: mqtt_filters --filter NAME <input-file>
 *   NAME in { full, bytecount }.
 * Exit: 0 = accepted (filter PASS and original returned 0),
 *       2 = blocked/rejected (filter DROP, or original returned an error),
 *       1 = usage/IO error. A sanitizer abort exits nonzero via the runtime
 *           (would mean the filter FAILED to block a crashing input).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../benchmark/CVE-2020-10062/entry.h"
#include "filter_abi.h"

#define MQTT_MAX_LENGTH_BYTES 4
#define MQTT_MAX_PAYLOAD_SIZE 0x0FFFFFFF
#define MQTT_LENGTH_VALUE_MASK 0x7F
#define MQTT_LENGTH_CONTINUATION_BIT 0x80
#define MQTT_LENGTH_SHIFT 7
#define EINVAL 22

/* The unmodified vulnerable decoder (non-static in vuln.c). */
extern int packet_length_decode(struct buf_ctx *buf, u32_t *length);

/* ---- PP: packet_length_decode entry ---------------------------------- *
 * Full day-zero filter. A bounded (<=4 byte), bounds-checked re-scan of the
 * length varint. Equivalent to RapidPatch's expert filter, but it also
 * bounds every read against buf->end (RapidPatch reads buf->cur+0..4
 * unconditionally). DROP iff a 5th byte would be needed or the value would
 * exceed the payload cap; PASS otherwise (including short/truncated input,
 * which the original rejects with -EAGAIN on its own).
 */
static uint64_t filter_full(const struct buf_ctx *buf)
{
	const u8_t *p = buf->cur;
	u32_t length = 0U;
	u32_t shift = 0U;
	int bytes = 0;

	for (;;) {
		if (bytes >= MQTT_MAX_LENGTH_BYTES) {
			return set_return(FILTER_DROP, (uint32_t)-EINVAL);
		}
		if (p >= buf->end) {
			return set_return(FILTER_PASS, 0); /* original -> -EAGAIN */
		}
		length += ((u32_t)*p & MQTT_LENGTH_VALUE_MASK) << shift;
		shift += MQTT_LENGTH_SHIFT;
		bytes++;
		if ((*p & MQTT_LENGTH_CONTINUATION_BIT) == 0U) {
			break; /* terminating byte within 4 bytes */
		}
		p++;
	}
	if (length > MQTT_MAX_PAYLOAD_SIZE) {
		return set_return(FILTER_DROP, (uint32_t)-EINVAL);
	}
	return set_return(FILTER_PASS, 0);
}

/* ---- PP: do/while loop header, lifted to entry ----------------------- *
 * The official fix's first guard is `bytes >= MQTT_MAX_LENGTH_BYTES` at the
 * loop header. Lifted to a pure check over the input it becomes "the varint
 * terminates within 4 bytes" -- the same scan without the payload-cap
 * clause. Kept separate to show the cap is redundant once the byte bound
 * holds (identical verdicts to filter_full).
 */
static uint64_t filter_bytecount(const struct buf_ctx *buf)
{
	const u8_t *p = buf->cur;
	int bytes = 0;

	for (;;) {
		if (bytes >= MQTT_MAX_LENGTH_BYTES) {
			return set_return(FILTER_DROP, (uint32_t)-EINVAL);
		}
		if (p >= buf->end) {
			return set_return(FILTER_PASS, 0);
		}
		bytes++;
		if ((*p & MQTT_LENGTH_CONTINUATION_BIT) == 0U) {
			break;
		}
		p++;
	}
	return set_return(FILTER_PASS, 0);
}

int main(int argc, char **argv)
{
	const char *name = NULL;
	int argi = 1;

	if (argc == 4 && strcmp(argv[1], "--filter") == 0) {
		name = argv[2];
		argi = 3;
	}
	if (!name || argc - argi != 1) {
		fprintf(stderr, "usage: %s --filter {full|bytecount} <input-file>\n",
			argv[0]);
		return 1;
	}

	FILE *f = fopen(argv[argi], "rb");
	if (!f) { perror("fopen"); return 1; }
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	if (n < 1) { fclose(f); fprintf(stderr, "need >=1 byte\n"); return 1; }

	u8_t *data = (u8_t *)malloc((size_t)n);
	if (!data) { fclose(f); return 1; }
	if (fread(data, 1, (size_t)n, f) != (size_t)n) {
		fclose(f); free(data); return 1;
	}
	fclose(f);

	/* Place the cursor where it is at packet_length_decode entry: just past
	 * the 1-byte fixed-header type, exactly as fixed_header_decode does. */
	struct buf_ctx view = { .cur = data + 1, .end = data + n };

	uint64_t r;
	if (strcmp(name, "full") == 0)           r = filter_full(&view);
	else if (strcmp(name, "bytecount") == 0) r = filter_bytecount(&view);
	else { fprintf(stderr, "unknown filter %s\n", name); free(data); return 1; }

	uint32_t op = filter_op(r);
	if (op == FILTER_DROP) {
		printf("FILTER=%s op=DROP rc=%d (blocked)\n", name, filter_rc(r));
		free(data);
		return 2;
	}

	/* PASS: run the real, unmodified vulnerable decoder on a fresh view. */
	struct buf_ctx run = { .cur = data + 1, .end = data + n };
	u32_t length = 0;
	int rc = packet_length_decode(&run, &length);
	printf("FILTER=%s op=PASS -> decode rc=%d length=0x%08x\n", name, rc, length);
	free(data);
	return rc == 0 ? 0 : 2;
}
