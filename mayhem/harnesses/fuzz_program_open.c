// libFuzzer harness for xdp_program__open_file() (lib/libxdp/libxdp.c): libxdp opening a
// BPF ELF object (as xdp-loader does with a user-supplied file), picking the XDP program
// and parsing its BTF run-config (_xdp_run_config / priority / chain-call actions).
// Nothing is loaded into the kernel: only open + accessors + close.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>

static char path[4096];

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
	int fd;

	(void)argc; (void)argv;
	libbpf_set_print(quiet_libbpf);
	libxdp_set_print(quiet_libxdp);
	snprintf(path, sizeof(path), "%s/xdp-fuzz-obj-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		abort();
	close(fd);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct xdp_program *prog;
	char buf[256];
	FILE *f;
	int act;

	f = fopen(path, "wb");
	if (!f)
		abort();
	if (size && fwrite(data, 1, size, f) != size)
		abort();
	fclose(f);

	prog = xdp_program__open_file(path, NULL, NULL);
	if (libxdp_get_error(prog) || !prog)
		return 0;

	(void)xdp_program__name(prog);
	(void)xdp_program__run_prio(prog);
	for (act = 0; act <= 5; act++)
		(void)xdp_program__chain_call_enabled(prog, act);
	xdp_program__print_chain_call_actions(prog, buf, sizeof(buf));
	xdp_program__print_chain_call_actions(prog, buf, 4);
	(void)xdp_program__xdp_frags_support(prog);
	xdp_program__set_run_prio(prog, 10);
	xdp_program__set_chain_call_enabled(prog, 1, true);
	xdp_program__close(prog);
	return 0;
}
