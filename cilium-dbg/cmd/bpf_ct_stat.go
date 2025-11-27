package cmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/command"
	"github.com/cilium/cilium/pkg/common"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/timestamp"
	"github.com/spf13/cobra"
)

// bpfCtListCmd represents the bpf_ct_list command
var (
	bpfCtStatCmd = &cobra.Command{
		Use:     "stat ( global | endpoint | cluster ) [identifier]",
		Aliases: []string{"stat"},
		Short:   "Stat connection tracking entries",
		PreRun:  requireEndpointIDorGlobal,
		Run: func(cmd *cobra.Command, args []string) {
			t, id, err := parseArgs(args)
			if err != nil {
				cmd.PrintErrf("Invalid argument: %s", err.Error())
				return
			}
			common.RequireRootPrivilege("cilium bpf ct stat")
			doStat(getMaps(t, id))
		},
	}
)

func init() {
	BPFCtCmd.AddCommand(bpfCtStatCmd)
	bpfCtStatCmd.Flags().StringVar(&timeDiffClockSourceMode, "time-diff-clocksource-mode", "", "manually set clock source mode (instead of contacting the server)")
	bpfCtStatCmd.Flags().Int64Var(&timeDiffClockSourceHz, "time-diff-clocksource-hz", 250, "manually set clock source Hz")
	command.AddOutputOption(bpfCtStatCmd)
}

type ctMapsStat struct {
	Maps map[string]ctMapStat `json:"maps"`
}

type ctMapStat struct {
	Protocols map[string]ctProtocolStat `json:"protocols"`
}

type ctProtocolStat struct {
	Ingress ctLifetimeStat `json:"ingress"`
	Egress  ctLifetimeStat `json:"egress"`
	Service ctLifetimeStat `json:"service"`
}

type ctLifetimeStat struct {
	Alive   uint32 `json:"alive"`
	Expired uint32 `json:"expired"`
}

func doStat(maps []ctmap.CtMap) {
	stats := &ctMapsStat{
		Maps: make(map[string]ctMapStat),
	}
	for _, m := range maps {
		path, err := m.Path()
		if err != nil {
			Fatalf("could not get path for CT map: %s", err)
		}
		name := filepath.Base(path)
		s, err := statCtMap(m)
		if err != nil {
			Fatalf("could not stat CT map %s: %s", name, err)
		}
		stats.Maps[name] = *s
	}

	out, err := json.Marshal(stats)
	if err != nil {
		Fatalf("could not marshal CT map stats: %s", err)
	}
	fmt.Println(string(out))
}

func statCtMap(m ctmap.CtMap) (*ctMapStat, error) {
	stat := &ctMapStat{
		Protocols: make(map[string]ctProtocolStat),
	}

	clockSource, err := getClockSource()
	if err != nil {
		return nil, err
	}

	callback := func(key bpf.MapKey, value bpf.MapValue) {
		record := ctmap.CtMapRecord{Key: key.(ctmap.CtKey), Value: *value.(*ctmap.CtEntry)}

		protocol := record.Key.GetNextHeader().String()

		protocolStat := ctProtocolStat{
			Ingress: ctLifetimeStat{},
			Egress:  ctLifetimeStat{},
			Service: ctLifetimeStat{},
		}
		if s, ok := stat.Protocols[protocol]; ok {
			protocolStat = s
		}

		now, err := timestamp.GetCTCurTime(clockSource)
		if err != nil {
			Fatalf("could not get current time: %s", err)
		}

		isExpired := now > uint64(record.Value.Lifetime)

		flag := record.Key.GetFlags()
		if flag&ctmap.TUPLE_F_SERVICE != 0 {
			if isExpired {
				protocolStat.Service.Expired++
			} else {
				protocolStat.Service.Alive++
			}
		} else if flag&ctmap.TUPLE_F_IN != 0 {
			if isExpired {
				protocolStat.Ingress.Expired++
			} else {
				protocolStat.Ingress.Alive++
			}
		} else if flag&ctmap.TUPLE_F_OUT != 0 {
			if isExpired {
				protocolStat.Egress.Expired++
			} else {
				protocolStat.Egress.Alive++
			}
		}
		stat.Protocols[protocol] = protocolStat
	}

	if err := m.DumpWithCallback(callback); err != nil {
		return nil, err
	}

	return stat, nil
}
