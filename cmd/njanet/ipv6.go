package main

import (
	"fmt"
	"os"

	"github.com/MAliffadlan/njanet/internal/controller"
)

// cmdRABlackhole is an internal child command. It keeps the target's IPv6
// default route suppressed while the throttle is active.
func cmdRABlackhole(args []string) {
	if len(args) != 6 {
		os.Exit(2)
	}
	// args: marker, iface, target, gateway link-local, target MAC, local MAC
	if err := controller.RunRABlackhole(args[1], args[2], args[3], args[4], args[5]); err != nil {
		fmt.Fprintf(os.Stderr, "IPv6 RA blackhole: %v\n", err)
		os.Exit(1)
	}
}
