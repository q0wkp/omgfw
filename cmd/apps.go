package cmd

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/q0wkp/omgfw/apps"
	"github.com/q0wkp/omgfw/apps/capture"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
)

// Flags of the apps commands
var (
	appsTables     []string
	appsAddresses  string
	appsEach       bool
	appsAppID      string
	appsBackground []string
)

var appsCmd = &cobra.Command{
	Use:   "apps",
	Short: "Recognise applications in recordings, and make the tables they are recognised by",
}

var appsFindCmd = &cobra.Command{
	Use:   "find [flags] <RECORDING>...",
	Short: "List the applications that recordings (pcap or pcapng) show, a row for each device and application",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		tables, current, err := appsOf(appsTables, appsAddresses)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return findApps(ctx, cmd.OutOrStdout(), args, tables, current, appsEach)
	},
}

var appsCollectCmd = &cobra.Command{
	Use:   "collect --app <ID> [flags] <RECORDING>...",
	Short: "Propose table rows for an application from recordings of a device that ran it",
	Long: `Propose table rows for an application from recordings of a device that ran it.

What the recordings given with --background also show is left out, so record the
same device without the application too, for as long as you can. The rows go to
the standard output, those for names.tsv first and those for patterns.tsv after
them. Read each before you take it: what the system or a common library does shows
up here when the background has not shown it. The connections that no row holds for
and that the background has not shown are listed at the end, as comments.`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		tables, _, err := appsOf(appsTables, "")
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return collectApp(ctx, cmd.OutOrStdout(), args, appsBackground, tables, appsAppID)
	},
}

var appsNamesCmd = &cobra.Command{
	Use:   "names",
	Short: "List the server names that applications are recognised by, for another program to use",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		tables, _, err := appsOf(appsTables, "")
		if err != nil {
			return err
		}
		return listNames(cmd.OutOrStdout(), tables)
	},
}

func init() {
	appsCmd.PersistentFlags().StringSliceVar(&appsTables, "tables", nil,
		"directory with more tables, after those that come with the program (may be given several times)")
	appsFindCmd.Flags().StringVar(&appsAddresses, "addresses", "", "file of current addresses")
	appsFindCmd.Flags().BoolVar(&appsEach, "each", false, "list every connection instead")
	appsCollectCmd.Flags().StringVar(&appsAppID, "app", "", "the application's id in apps.tsv")
	appsCollectCmd.Flags().StringSliceVar(&appsBackground, "background", nil,
		"recording without the application (may be given several times)")
	_ = appsCollectCmd.MarkFlagRequired("app")
	appsCmd.AddCommand(appsFindCmd, appsCollectCmd, appsNamesCmd)
	rootCmd.AddCommand(appsCmd)
}

// appsOf reads the tables, and the file of current addresses when one is given.
func appsOf(dirs []string, addresses string) (*apps.Tables, *apps.Current, error) {
	var tables *apps.Tables
	var err error
	if len(dirs) == 0 {
		tables, err = apps.Builtin()
	} else {
		tables, err = apps.Load(dirs)
	}
	if err != nil || addresses == "" {
		return tables, nil, err
	}
	return tables, apps.NewCurrent(addresses, tables, func(err error) {
		logger.Error("failed to read the current addresses, using those read before",
			zap.String("file", addresses), zap.Error(err))
	}), nil
}

func signText(own bool) string {
	if own {
		return "own"
	}
	return "part"
}

func listNames(out io.Writer, tables *apps.Tables) error {
	w := bufio.NewWriter(out)
	fmt.Fprintln(w, "match\tname\tsign\tapp\tapp_name\tkind")
	for _, n := range tables.Names() {
		match := "exact"
		if n.Below {
			match = "suffix"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", match, n.Name, signText(n.Sign.Own), n.Sign.App.ID, n.Sign.App.Name,
			n.Sign.App.Kind)
	}
	return w.Flush()
}

func findApps(ctx context.Context, out io.Writer, files []string, tables *apps.Tables, current *apps.Current, each bool) error {
	w := bufio.NewWriter(out)
	defer w.Flush()
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	const clock = "2006-01-02T15:04:05Z07:00"
	conns := make(map[int64]capture.Found)
	if err := capture.Find(ctx, files, tables, current, func(id int64, f capture.Found) {
		if old, ok := conns[id]; ok {
			f.Time = old.Time
		}
		conns[id] = f
	}); err != nil {
		return err
	}
	list := make([]capture.Found, 0, len(conns))
	for _, f := range conns {
		list = append(list, f)
	}
	slices.SortFunc(list, func(a, b capture.Found) int {
		return cmp.Or(a.Time.Compare(b.Time), a.Device.Compare(b.Device))
	})
	if each {
		fmt.Fprintln(w, "time\ttransport\tdevice\tserver\tapp\tname\tkind\tsure\tsigns")
		for _, f := range list {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", f.Time.UTC().Format(clock), f.Transport, f.Device,
				f.Server, f.ID, f.Name, f.Kind, yes(f.Sure), strings.Join(f.Signs, " "))
		}
		return nil
	}
	type key struct{ device, app string }
	type total struct {
		capture.Found
		conns, sure int
		signs       map[string]bool
	}
	totals := make(map[key]*total)
	var order []*total
	for _, f := range list {
		k := key{f.Device.Addr().String(), f.ID}
		t := totals[k]
		if t == nil {
			t = &total{Found: f, signs: make(map[string]bool)}
			totals[k] = t
			order = append(order, t)
		}
		t.conns++
		if f.Sure {
			t.sure++
		}
		for _, s := range f.Signs {
			t.signs[s] = true
		}
	}
	fmt.Fprintln(w, "device\tapp\tname\tkind\tconnections\tsure\tfirst_seen\tsigns")
	for _, t := range order {
		signs := make([]string, 0, len(t.signs))
		for s := range t.signs {
			signs = append(signs, s)
		}
		slices.Sort(signs)
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n", t.Device.Addr(), t.ID, t.Name, t.Kind, t.conns, t.sure,
			t.Time.UTC().Format(clock), strings.Join(signs, " "))
	}
	return nil
}

func collectApp(ctx context.Context, out io.Writer, files, background []string, tables *apps.Tables, id string) error {
	conns, err := capture.Conns(ctx, files)
	if err != nil {
		return err
	}
	var without []*capture.Conn
	if len(background) > 0 {
		if without, err = capture.Conns(ctx, background); err != nil {
			return err
		}
	}
	p := capture.Propose(conns, capture.NewBackground(without), tables)
	w := bufio.NewWriter(out)
	defer w.Flush()
	fmt.Fprintf(w, "# %d connections, %d of them like the background's, %d without a row\n", p.Conns, p.Same, len(p.Left))
	for _, names := range []bool{true, false} {
		if names {
			fmt.Fprintln(w, "# names.tsv\nid\tapp\tmatch\tname\tsign\tconnections\tnote")
		} else {
			fmt.Fprintln(w, "# patterns.tsv\nid\tapp\tconditions\tsign\tconnections\tnote")
		}
		for i, r := range p.Rows {
			if (r.Match != "") != names {
				continue
			}
			what := r.What
			if names {
				what = r.Match + "\t" + r.What
			}
			fmt.Fprintf(w, "%s-%d\t%s\t%s\t%s\t%d\t%s\n", id, i+1, id, what, signText(r.Own), r.Conns, r.Note)
		}
	}
	for _, c := range p.Left {
		fmt.Fprintf(w, "# left: %s %s %s length %d begins %x\n", c.Transport, c.Server, cmp.Or(c.Name, c.Looked, "without a name"),
			c.UpLen, c.Up[:min(len(c.Up), 16)])
	}
	return nil
}
