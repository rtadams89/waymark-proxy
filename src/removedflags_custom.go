package main

// Removed flags: accepted, ignored and logged. -reset_ac exits.

import (
	"flag"
	"fmt"
	"os"
	"sort"
)

// removedFlag accepts -name, -name=true and -name=false, or -name value
// when takesValue is set.
type removedFlag struct {
	set        bool
	takesValue bool
}

func (f *removedFlag) String() string   { return "" }
func (f *removedFlag) IsBoolFlag() bool { return !f.takesValue }
func (f *removedFlag) Set(string) error { f.set = true; return nil }

type removedFlagInfo struct {
	version    string // the Waymark version that removed it
	note       string // shown in the log
	takesValue bool
}

var removedFlagNotes = map[string]removedFlagInfo{
	"noauth":                  {"3.0.0", "sign-in to the admin console is always on", false},
	"reset_ac":                {"3.0.0", "use -set-admin-password, which sets a password without deleting the admin accounts", false},
	"default_inbound_enabled": {"3.0.0", "the proxy always starts", false},
	"cfgupgrade":              {"3.0.0", "it did nothing", false},
	"plugin":                  {"3.8.0", "plugins were removed", true},
}

var removedFlags = map[string]*removedFlag{}

func init() {
	for name, info := range removedFlagNotes {
		f := &removedFlag{takesValue: info.takesValue}
		removedFlags[name] = f
		flag.Var(f, name, "Removed in Waymark "+info.version+" and ignored: "+info.note)
	}
}

func removedFlagWarnings() []string {
	names := []string{}
	for name, f := range removedFlags {
		if f.set {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	warnings := []string{}
	for _, name := range names {
		info := removedFlagNotes[name]
		warnings = append(warnings, "Warning: -"+name+" was removed in Waymark "+info.version+" and is ignored ("+info.note+"). Remove it from the service's ExecStart.")
	}
	return warnings
}

// refuseRemovedCommands exits when -reset_ac was given.
func refuseRemovedCommands() {
	if removedFlags["reset_ac"].set {
		fmt.Fprintln(os.Stderr, "-reset_ac was removed in Waymark 3.0.0. To set an admin password, stop Waymark and run waymark -set-admin-password in Waymark's folder, as the user it runs as.")
		os.Exit(1)
	}
}

func logRemovedFlags() {
	for _, w := range removedFlagWarnings() {
		SystemWideLogger.PrintAndLog("system", w, nil)
	}
}
