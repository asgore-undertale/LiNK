package main

import (
	"context"
	"fmt"
	"os"

	"text/tabwriter"
	"time"

	"github.com/cachy/link/internal/app"
	"github.com/cachy/link/internal/control"
)

// runPeers lists or edits paired devices.
//
// When a service is running, the work goes through it rather than straight to
// the file. The service may be running as a different account with its own
// configuration, and editing the wrong copy is why "link peers forget" could
// appear to succeed while the service carried on admitting the device.
func runPeers(ctx context.Context, args []string) error {
	client, _ := control.Dial()

	if len(args) > 0 {
		switch args[0] {
		case "forget", "remove", "rm":
			if len(args) < 2 {
				return fmt.Errorf("usage: link peers forget <device>")
			}
			return peersForget(ctx, client, args[1])
		case "rename", "mv":
			if len(args) < 3 {
				return fmt.Errorf("usage: link peers rename <device> <new-name>")
			}
			return peersRename(ctx, client, args[1], args[2])
		default:
			return fmt.Errorf("unknown subcommand %q; usage: link peers [forget|rename] ...", args[0])
		}
	}
	return peersList(ctx, client)
}

func peersForget(ctx context.Context, client *control.Client, name string) error {
	if client != nil {
		resp, err := client.Do(ctx, control.Request{Op: control.OpForget, Arg: name})
		if err == nil {
			if err := resp.Err(); err != nil {
				return err
			}
			fmt.Println(resp.Message)
			return nil
		}
	}
	a, err := app.New(newCLIUI(true))
	if err != nil {
		return err
	}
	removed, err := a.Peers().Forget(name)
	if err != nil {
		return err
	}
	if !removed {
		return fmt.Errorf("no paired device named %q", name)
	}
	fmt.Printf("forgot %s\n", name)
	return nil
}

func peersRename(ctx context.Context, client *control.Client, oldName, newName string) error {
	if client != nil {
		resp, err := client.Do(ctx, control.Request{Op: control.OpRename, Arg: oldName + " " + newName})
		if err == nil {
			if err := resp.Err(); err != nil {
				return err
			}
			fmt.Println(resp.Message)
			return nil
		}
	}
	a, err := app.New(newCLIUI(true))
	if err != nil {
		return err
	}
	got, err := a.Peers().Rename(oldName, newName)
	if err != nil {
		return err
	}
	fmt.Printf("%s is now %s\n", oldName, got)
	return nil
}

func peersList(ctx context.Context, client *control.Client) error {
	// Ask the service first, so the list shown is the one actually in force.
	if client != nil {
		resp, err := client.Do(ctx, control.Request{Op: control.OpPeers})
		if err == nil && resp.Err() == nil {
			status, _ := client.Do(ctx, control.Request{Op: control.OpStatus})
			if status != nil && status.Status != nil {
				fmt.Printf("service:   running as device %s  %s\n",
					status.Status.Device, status.Status.Fingerprint)
			}
			printPeers(resp.Peers)
			return nil
		}
	}

	a, err := app.New(newCLIUI(true))
	if err != nil {
		return err
	}
	fmt.Printf("this device: %s  %s\n", a.Name(), a.Fingerprint())
	fmt.Printf("config:      %s\n\n", a.ConfigDir())

	printPeers(control.DescribePeers(a.Peers().List()))
	return nil
}

func printPeers(list []control.PeerInfo) {
	if len(list) == 0 {
		fmt.Println("No paired devices yet.")
		fmt.Println("Run \"link pair\" here, then \"link connect <code>\" on the other machine.")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tFINGERPRINT\tLAST SEEN\tADDRESS")
	for _, p := range list {
		addr := p.Address
		if addr == "" {
			addr = "unknown"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, p.Fingerprint, humanSince(p.LastSeen), addr)
	}
	_ = w.Flush()
}

// humanSince renders a timestamp as a short relative age.
func humanSince(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}
