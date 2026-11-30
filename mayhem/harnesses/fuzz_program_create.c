// libFuzzer harness for xdp_program__create() (lib/libxdp/libxdp.c) with a caller-
// controlled opts->sz: the OPTS_VALID / libxdp_validate_opts / OPTS_GET size-checking
// in libxdp_internal.h, the option-combination checks, then the open_file / find_file
// paths. The opts struct is heap-allocated at exactly sz bytes so ASan sees any read
// past what the caller declared. Kernel-facing fields (id, fd, pin_path, obj) stay
// zero, so nothing reaches the kernel.
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libgen.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>

static char path[4096];
static char dir[4096];
static char base[4096];

static int quiet_libbpf(enum libbpf_print_level l, const char *f, va_list ap)
{
	(void)l; (void)f; (void)ap;
	return 0;
}
static int quiet_libxdp(enum libxdp_print_level l, const char *f, va_list ap)
{
	(void)l; (void)f; (void)ap;
	return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	const char *tmp = getenv("TMPDIR");
	char cp[4096];
	int fd;

	(void)argc; (void)argv;
	libbpf_set_print(quiet_libbpf);
	libxdp_set_print(quiet_libxdp);
	snprintf(path, sizeof(path), "%s/xdp-fuzz-create-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		abort();
	close(fd);
	snprintf(cp, sizeof(cp), "%s", path);
	snprintf(dir, sizeof(dir), "%s", dirname(cp));
	snprintf(cp, sizeof(cp), "%s", path);
	snprintf(base, sizeof(base), "%s", basename(cp));
	/* find_filename is resolved against LIBXDP_OBJECT_PATH */
	setenv("LIBXDP_OBJECT_PATH", dir, 1);
	return 0;
}

#define SET_FIELD(o, sz, field, val)                                          \
	do {                                                                  \
		if (offsetof(struct xdp_program_opts, field) +                \
			    sizeof(((struct xdp_program_opts *)0)->field) <=  \
		    (sz))                                                     \
			(o)->field = (val);                                   \
	} while (0)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const size_t full = sizeof(struct xdp_program_opts);
	struct xdp_program_opts *opts;
	struct xdp_program *prog;
	char name[64];
	size_t sz, alloc, namelen = 0, tail;
	uint8_t sel;
	FILE *f;

	if (size < 3)
		return 0;
	sz = (data[0] | (data[1] << 8)) % (2 * full + 1);
	sel = data[2];
	data += 3;
	size -= 3;

	/* the program name: bytes up to the first NUL (at most 63) */
	while (namelen < size && namelen < sizeof(name) - 1 && data[namelen])
		namelen++;
	memcpy(name, data, namelen);
	name[namelen] = '\0';
	if (namelen < size)
		namelen++;
	data += namelen;
	size -= namelen;

	/* bytes past the end of the known struct (checked by libxdp_is_mem_zeroed) */
	tail = sz > full ? sz - full : 0;
	/* libxdp always reads opts->sz itself, so the buffer holds at least that field */
	alloc = sz > sizeof(size_t) ? sz : sizeof(size_t);
	opts = malloc(alloc);
	if (!opts)
		return 0;
	memset(opts, 0, alloc);
	if (tail) {
		size_t n = tail < size ? tail : size;
		memcpy((char *)opts + full, data, n);
		data += n;
		size -= n;
	}

	f = fopen(path, "wb");
	if (!f)
		abort();
	if (size && fwrite(data, 1, size, f) != size)
		abort();
	fclose(f);

	/* the declared size never exceeds the allocation (the caller's side of the contract) */
	opts->sz = sz;
	if (sel & 1)
		SET_FIELD(opts, sz, prog_name, name);
	if (sel & 2)
		SET_FIELD(opts, sz, open_filename, path);
	if (sel & 4)
		SET_FIELD(opts, sz, find_filename, base);

	prog = xdp_program__create(opts);
	if (!libxdp_get_error(prog) && prog) {
		(void)xdp_program__name(prog);
		(void)xdp_program__run_prio(prog);
		xdp_program__close(prog);
	}
	free(opts);
	return 0;
}
