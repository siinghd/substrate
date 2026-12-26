package config

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/substrate-sh/substrate/internal/version"
)

// FromCommandLine is the command line noded and cell share: --config,
// --check-config and --version. It returns a config to run with, or nil and the
// code to exit with. Pass os.Args[1:] and LoadNode or LoadCell.
//
// Anything it does not understand is refused. An ignored --config would boot
// with defaults instead of the operator's file.
func FromCommandLine(name string, args []string, load func(path string) (*Config, error), stdout, stderr io.Writer) (*Config, int) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "path to the YAML config; - reads standard input")
	check := fs.Bool("check-config", false, "validate the config and environment, then exit")
	showVersion := fs.Bool("version", false, "print the version, then exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0
		}
		return nil, 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q\n", name, fs.Arg(0))
		fs.Usage()
		return nil, 2
	}
	configGiven := false
	fs.Visit(func(f *flag.Flag) { configGiven = configGiven || f.Name == "config" })
	if configGiven && *path == "" {
		fmt.Fprintf(stderr, "%s: --config needs a path\n", name)
		return nil, 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version.String(name))
		return nil, 0
	}
	cfg, err := load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return nil, 1
	}
	if *check {
		fmt.Fprintf(stdout, "%s: config ok (mode %s)\n", name, cfg.Mode)
		return nil, 0
	}
	return cfg, 0
}
