// libFuzzer harness for the pcapng writer (lib/util/xpcapng.c) used by xdpdump:
// section header, interface description and enhanced packet blocks with their option
// TLVs (comment, flags, dropcount, packet id, queue, verdict), padding and length maths.
// Output goes to /dev/null.
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "xpcapng.h"

struct reader {
	const uint8_t *d;
	size_t n;
};

static uint64_t take(struct reader *r, size_t bytes)
{
	uint64_t v = 0;
	size_t i;

	for (i = 0; i < bytes && r->n; i++, r->d++, r->n--)
		v |= (uint64_t)*r->d << (8 * i);
	return v;
}

/* NUL-terminated string of up to max bytes, or NULL when the length byte is 0xff */
static char *take_str(struct reader *r, size_t max)
{
	size_t len = take(r, 1);
	char *s;

	if (len == 0xff)
		return NULL;
	len %= max + 1;
	if (len > r->n)
		len = r->n;
	s = malloc(len + 1);
	if (!s)
		abort();
	memcpy(s, r->d, len);
	s[len] = '\0';
	r->d += len;
	r->n -= len;
	return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct reader r = { data, size };
	struct xpcapng_dumper *pd;
	char *strs[4], *ifname, *ifdescr, *ifhw;
	uint8_t mac[6];
	int i, nif, npkt;

	for (i = 0; i < 4; i++)
		strs[i] = take_str(&r, 200);
	pd = xpcapng_dump_open("/dev/null", strs[0], strs[1], strs[2], strs[3]);
	for (i = 0; i < 4; i++)
		free(strs[i]);
	if (!pd)
		return 0;

	nif = 1 + take(&r, 1) % 2;
	for (i = 0; i < nif; i++) {
		uint16_t snap = take(&r, 2);
		uint64_t speed = take(&r, 8);
		uint8_t tsres = take(&r, 1);
		uint8_t hasmac = take(&r, 1) & 1;
		size_t k;

		for (k = 0; k < 6; k++)
			mac[k] = take(&r, 1);
		ifname = take_str(&r, 64);
		ifdescr = take_str(&r, 64);
		ifhw = take_str(&r, 64);
		xpcapng_dump_add_interface(pd, snap, ifname, ifdescr,
					   hasmac ? mac : NULL, speed, tsres, ifhw);
		free(ifname);
		free(ifdescr);
		free(ifhw);
	}

	for (npkt = 0; npkt < 16 && r.n; npkt++) {
		struct xpcapng_epb_options_s o = {};
		uint64_t packetid;
		uint32_t queue;
		int64_t verdict;
		uint8_t which = take(&r, 1);
		uint32_t ifid = take(&r, 1) % 3;
		uint32_t len = take(&r, 2);
		uint32_t caplen;
		uint64_t ts = take(&r, 8);
		char *comment;

		o.flags = take(&r, 4);
		o.dropcount = take(&r, 8);
		packetid = take(&r, 8);
		queue = take(&r, 4);
		verdict = (int64_t)take(&r, 8);
		comment = (which & 8) ? take_str(&r, 100) : NULL;
		if (which & 1)
			o.packetid = &packetid;
		if (which & 2)
			o.queue = &queue;
		if (which & 4)
			o.xdp_verdict = &verdict;
		o.comment = comment;
		/* the packet buffer must hold caplen bytes (xdpdump's contract: caplen <= len) */
		caplen = r.n < len ? r.n : len;
		xpcapng_dump_enhanced_pkt(pd, ifid, r.d, len, caplen, ts,
					  (which & 0x10) ? NULL : &o);
		r.d += caplen;
		r.n -= caplen;
		free(comment);
	}

	xpcapng_dump_flush(pd);
	xpcapng_dump_close(pd);
	return 0;
}
