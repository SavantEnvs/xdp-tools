// libFuzzer harness for parse_cmdline_args() (lib/util/params.c), the command-line
// parser shared by every xdp-tools CLI (xdp-loader, xdp-filter, xdpdump, ...).
// Input: NUL-separated argv strings (argv[0] is fixed). The option table covers every
// OPT_* type the tools use, so every handle_* converter and the getopt_long setup
// in prog_options_to_options() are reached.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>
#include "params.h"
#include "logging.h"

struct fcfg {
	bool b;
	unsigned int flags;
	char *str;
	__u8 u8;
	__u16 u16;
	__u32 u32;
	struct u32_multi u32m;
	__u64 u64;
	struct mac_addr mac;
	struct iface iface;
	struct iface *ifaces;
	struct ip_addr ip;
	unsigned int mode;
	struct multistring ms;
	struct ip_addr pos_ip;
	__u16 pos_port;
	struct multistring pos_rest;
};

static const struct flag_val fflags[] = {
	{"src", 1}, {"dst", 2}, {"tcp", 4}, {"udp", 8}, {}
};
static const struct enum_val fmodes[] = {
	{"native", 1}, {"skb", 2}, {"hw", 3}, {"unspecified", 0}, {NULL, 0}
};

static const struct fcfg defaults = { .mode = 0, .u32 = 7 };

static const struct prog_option opt_template[] = {
	DEFINE_OPTION("bool", OPT_BOOL, struct fcfg, b, .short_opt = 'b', .help = "b"),
	DEFINE_OPTION("flags", OPT_FLAGS, struct fcfg, flags, .short_opt = 'f',
		      .typearg = (void *)fflags, .metavar = "<f>", .help = "f"),
	DEFINE_OPTION("string", OPT_STRING, struct fcfg, str, .short_opt = 's', .help = "s"),
	DEFINE_OPTION("u8", OPT_U8, struct fcfg, u8, .short_opt = '8', .help = "u8"),
	DEFINE_OPTION("u16", OPT_U16, struct fcfg, u16, .short_opt = '6', .help = "u16", .hex = true),
	DEFINE_OPTION("u32", OPT_U32, struct fcfg, u32, .short_opt = '3', .help = "u32"),
	DEFINE_OPTION("u32-multi", OPT_U32_MULTI, struct fcfg, u32m, .short_opt = 'U',
		      .help = "u32m", .min_num = 1, .max_num = 4),
	DEFINE_OPTION("u64", OPT_U64, struct fcfg, u64, .short_opt = '4', .help = "u64"),
	DEFINE_OPTION("mac", OPT_MACADDR, struct fcfg, mac, .short_opt = 'M', .help = "mac"),
	DEFINE_OPTION("ifname", OPT_IFNAME, struct fcfg, iface, .short_opt = 'i', .help = "if"),
	DEFINE_OPTION("ifnames", OPT_IFNAME_MULTI, struct fcfg, ifaces, .short_opt = 'I', .help = "ifs"),
	DEFINE_OPTION("ip", OPT_IPADDR, struct fcfg, ip, .short_opt = 'a', .help = "ip"),
	DEFINE_OPTION("mode", OPT_ENUM, struct fcfg, mode, .short_opt = 'm',
		      .typearg = (void *)fmodes, .metavar = "<mode>", .help = "mode"),
	DEFINE_OPTION("multi", OPT_MULTISTRING, struct fcfg, ms, .short_opt = 'S', .help = "ms"),
	DEFINE_OPTION("hidden-opt", OPT_BOOL, struct fcfg, b, .hidden = true),
	DEFINE_OPTION("addr", OPT_IPADDR, struct fcfg, pos_ip, .positional = true,
		      .metavar = "<addr>", .required = true, .help = "addr"),
	DEFINE_OPTION("port", OPT_U16, struct fcfg, pos_port, .positional = true,
		      .metavar = "<port>", .help = "port"),
	DEFINE_OPTION("rest", OPT_MULTISTRING, struct fcfg, pos_rest, .positional = true,
		      .metavar = "<rest>", .help = "rest"),
	END_OPTIONS
};

#define MAX_ARGS 32

static int quiet_libbpf(enum libbpf_print_level l, const char *f, va_list ap)
{
	(void)l; (void)f; (void)ap;
	return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc; (void)argv;
	libbpf_set_print(quiet_libbpf);
	silence_libxdp_logging();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct prog_option opts[sizeof(opt_template) / sizeof(opt_template[0])];
	char *argv[MAX_ARGS + 2];
	struct fcfg cfg;
	struct iface *it, *nx;
	char *buf;
	int argc = 1;
	size_t i, start = 0;

	buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	argv[0] = "xdp-fuzz";
	for (i = 0; i <= size && argc <= MAX_ARGS; i++) {
		if (buf[i] == '\0') {
			argv[argc++] = buf + start;
			start = i + 1;
		}
	}
	argv[argc] = NULL;

	/* Per-input state reset: the option table's num_set counters, getopt's
	 * globals and the log level (-v raises it) are all process-global. */
	memcpy(opts, opt_template, sizeof(opt_template));
	memset(&cfg, 0, sizeof(cfg));
	optind = 0;
	opterr = 0;
	set_log_level(LOG_WARN);

	parse_cmdline_args(argc, argv, opts, &cfg, sizeof(cfg), "xdp-fuzz",
			   "xdp-fuzz [options] <addr> [port] [rest..]", "fuzz doc",
			   &defaults);

	free(cfg.u32m.vals);
	free(cfg.ms.strings);
	free(cfg.pos_rest.strings);
	for (it = cfg.ifaces; it; it = nx) {
		nx = it->next;
		free(it);
	}
	free(buf);
	return 0;
}
