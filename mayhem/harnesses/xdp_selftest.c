// Known-answer functional tests for the userspace code the fuzz targets exercise:
// parse_cmdline_args() (lib/util/params.c), xdp_program__open_file()/__create() on a
// real BPF object (lib/libxdp/libxdp.c) and the pcapng writer (lib/util/xpcapng.c).
// Prints one "PASS <name>" / "FAIL <name>" line per check. Needs no privileges.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>
#include "params.h"
#include "logging.h"
#include "xpcapng.h"

static int failures;
#define CHECK(name, cond)                                                     \
	do {                                                                  \
		if (cond)                                                     \
			printf("PASS %s\n", name);                            \
		else {                                                        \
			printf("FAIL %s\n", name);                            \
			failures++;                                           \
		}                                                             \
	} while (0)

struct tcfg {
	bool b;
	unsigned int flags;
	char *str;
	__u16 u16;
	__u32 u32;
	struct u32_multi u32m;
	struct mac_addr mac;
	struct ip_addr ip;
	unsigned int mode;
	struct multistring ms;
	__u16 pos_port;
};
static const struct flag_val tflags[] = { {"src", 1}, {"dst", 2}, {"tcp", 4}, {} };
static const struct enum_val tmodes[] = { {"native", 1}, {"skb", 2}, {NULL, 0} };

static struct prog_option topts[] = {
	DEFINE_OPTION("bool", OPT_BOOL, struct tcfg, b, .short_opt = 'b'),
	DEFINE_OPTION("flags", OPT_FLAGS, struct tcfg, flags, .short_opt = 'f', .typearg = (void *)tflags),
	DEFINE_OPTION("string", OPT_STRING, struct tcfg, str, .short_opt = 's'),
	DEFINE_OPTION("u16", OPT_U16, struct tcfg, u16),
	DEFINE_OPTION("u32", OPT_U32, struct tcfg, u32),
	DEFINE_OPTION("u32-multi", OPT_U32_MULTI, struct tcfg, u32m, .short_opt = 'U'),
	DEFINE_OPTION("mac", OPT_MACADDR, struct tcfg, mac),
	DEFINE_OPTION("ip", OPT_IPADDR, struct tcfg, ip),
	DEFINE_OPTION("mode", OPT_ENUM, struct tcfg, mode, .short_opt = 'm', .typearg = (void *)tmodes),
	DEFINE_OPTION("multi", OPT_MULTISTRING, struct tcfg, ms, .short_opt = 'S'),
	DEFINE_OPTION("port", OPT_U16, struct tcfg, pos_port, .positional = true,
		      .metavar = "<port>", .required = true),
	END_OPTIONS
};

static int parse(int argc, char **argv, struct tcfg *cfg)
{
	struct prog_option *o;
	int i;

	/* real argv strings are writable (handle_flags splits in place) */
	for (i = 0; i < argc; i++)
		argv[i] = strdup(argv[i]);
	for (o = topts; o->type != OPT_NONE; o++)
		o->num_set = 0;
	memset(cfg, 0, sizeof(*cfg));
	optind = 0;
	opterr = 0;
	return parse_cmdline_args(argc, argv, topts, cfg, sizeof(*cfg), "t", "t", "t", NULL);
}

static int quiet_libbpf(enum libbpf_print_level l, const char *f, va_list ap)
{
	(void)l; (void)f; (void)ap;
	return 0;
}

int main(int argc, char **argv)
{
	const char *obj = argc > 1 ? argv[1] : "lib/testing/xdp_pass.o";
	char *a1[] = { "t", "-b", "--flags", "src,tcp", "-s", "hello", "--u16", "65535",
		       "--u32", "123456", "-U", "1", "-U", "7", "--mac", "aa:bb:cc:01:02:03",
		       "--ip", "192.0.2.7", "-m", "skb", "-S", "x", "-S", "y", "8080", NULL };
	char *a2[] = { "t", "--u16", "65536", "1", NULL };
	char *a3[] = { "t", "--mode", "bogus", "1", NULL };
	char *a4[] = { "t", "-b", NULL };
	char *a5[] = { "t", "--fla", "dst", "--u32-m", "9", "2", NULL };
	struct xdp_program *prog;
	struct tcfg cfg;
	char buf[256];
	struct stat st;
	int r;

	libbpf_set_print(quiet_libbpf);
	silence_libxdp_logging();
	set_log_level(LOG_WARN);

	r = parse(25, a1, &cfg);
	CHECK("params_full_ok", r == 0);
	CHECK("params_bool", cfg.b);
	CHECK("params_flags", cfg.flags == 5);
	CHECK("params_string", cfg.str && !strcmp(cfg.str, "hello"));
	CHECK("params_u16", cfg.u16 == 65535);
	CHECK("params_u32", cfg.u32 == 123456);
	CHECK("params_u32_multi", cfg.u32m.num_vals == 2 && cfg.u32m.vals &&
	      cfg.u32m.vals[0] == 1 && cfg.u32m.vals[1] == 7);
	CHECK("params_mac", cfg.mac.addr[0] == 0xaa && cfg.mac.addr[2] == 0xcc && cfg.mac.addr[5] == 3);
	CHECK("params_ip", cfg.ip.af == AF_INET && cfg.ip.addr.addr4.s_addr == htonl(0xc0000207));
	CHECK("params_enum", cfg.mode == 2);
	CHECK("params_multistring", cfg.ms.num_strings == 2 && !strcmp(cfg.ms.strings[1], "y"));
	CHECK("params_positional", cfg.pos_port == 8080);
	free(cfg.u32m.vals);
	free(cfg.ms.strings);
	CHECK("params_u16_overflow_rejected", parse(4, a2, &cfg) != 0);
	CHECK("params_bad_enum_rejected", parse(4, a3, &cfg) != 0);
	CHECK("params_missing_required", parse(2, a4, &cfg) != 0);
	r = parse(6, a5, &cfg);
	CHECK("params_long_prefix", r == 0 && cfg.flags == 2 && cfg.u32m.num_vals == 1 &&
	      cfg.u32m.vals[0] == 9 && cfg.pos_port == 2);
	free(cfg.u32m.vals);

	prog = xdp_program__open_file(obj, NULL, NULL);
	CHECK("libxdp_open_file", prog && !libxdp_get_error(prog));
	if (prog && !libxdp_get_error(prog)) {
		CHECK("libxdp_name", !strcmp(xdp_program__name(prog), "xdp_pass"));
		CHECK("libxdp_btf_run_prio", xdp_program__run_prio(prog) == 10);
		CHECK("libxdp_default_chain_pass", xdp_program__chain_call_enabled(prog, XDP_PASS));
		CHECK("libxdp_default_chain_drop", !xdp_program__chain_call_enabled(prog, XDP_DROP));
		xdp_program__set_run_prio(prog, 7);
		CHECK("libxdp_set_prio", xdp_program__run_prio(prog) == 7);
		xdp_program__set_chain_call_enabled(prog, XDP_DROP, true);
		r = xdp_program__print_chain_call_actions(prog, buf, sizeof(buf));
		CHECK("libxdp_print_chain", r == 0 && !strcmp(buf, "XDP_DROP,XDP_PASS"));
		xdp_program__close(prog);
	}
	{
		DECLARE_LIBXDP_OPTS(xdp_program_opts, o, .open_filename = obj, .prog_name = "xdp_pass");
		prog = xdp_program__create(&o);
		CHECK("libxdp_create", prog && !libxdp_get_error(prog) &&
		      !strcmp(xdp_program__name(prog), "xdp_pass"));
		if (prog && !libxdp_get_error(prog))
			xdp_program__close(prog);
	}
	{
		DECLARE_LIBXDP_OPTS(xdp_program_opts, o, .open_filename = obj, .find_filename = obj);
		prog = xdp_program__create(&o);
		CHECK("libxdp_create_conflict_rejected", libxdp_get_error(prog) != 0 || !prog);
	}
	{
		const char *tmp = getenv("TMPDIR");
		char path[4096];
		struct xpcapng_dumper *pd;
		uint8_t pkt[60] = { 1, 2, 3 };
		FILE *f;
		unsigned char hdr[4] = {0};

		snprintf(path, sizeof(path), "%s/xdp-selftest-%d.pcapng", tmp && *tmp ? tmp : "/tmp", getpid());
		pd = xpcapng_dump_open(path, "c", "hw", "os", "app");
		CHECK("pcapng_open", pd != NULL);
		if (pd) {
			CHECK("pcapng_add_if", xpcapng_dump_add_interface(pd, 1500, "eth0", "d", NULL, 1000, 9, NULL) == 0);
			CHECK("pcapng_pkt", xpcapng_dump_enhanced_pkt(pd, 0, pkt, 60, 60, 1, NULL));
			xpcapng_dump_close(pd);
			f = fopen(path, "rb");
			if (f) {
				if (fread(hdr, 1, 4, f) != 4)
					hdr[0] = 0;
				fclose(f);
			}
			CHECK("pcapng_shb_magic", hdr[0] == 0x0a && hdr[1] == 0x0d && hdr[2] == 0x0d && hdr[3] == 0x0a);
			CHECK("pcapng_size", stat(path, &st) == 0 && st.st_size > 100 && st.st_size % 4 == 0);
			unlink(path);
		}
	}
	printf("SUMMARY failures=%d\n", failures);
	return failures ? 1 : 0;
}
