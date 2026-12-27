package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

func collectHostTopology(ctx context.Context, exec CommandExecutor, prof *Profile) (*domain.HostTopologySnapshot, error) {
	ssOut, err := exec.Run(ctx, "/usr/bin/ss", "-tlnp")
	if err != nil {
		return nil, fmt.Errorf("ss -tlnp: %w", err)
	}
	listeners, err := domain.ParseSSTlnp(string(ssOut), prof.LANIPs)
	if err != nil {
		return nil, err
	}

	fstabBytes, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return nil, fmt.Errorf("read /etc/fstab: %w", err)
	}
	fstabMounts, err := domain.ParseFstab(string(fstabBytes))
	if err != nil {
		return nil, err
	}

	findmntOut, err := exec.Run(ctx, "/usr/bin/findmnt", "-rn", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS")
	if err != nil {
		return nil, fmt.Errorf("findmnt: %w", err)
	}
	liveMounts, err := domain.ParseFindmnt(string(findmntOut), prof.ExcludedFSTypes, prof.ExcludedTargetPrefixes)
	if err != nil {
		return nil, err
	}

	swapOut, err := exec.Run(ctx, "/usr/sbin/swapon", "--show", "--bytes")
	if err != nil {
		return nil, fmt.Errorf("swapon: %w", err)
	}
	swapDevices, err := domain.ParseSwapon(string(swapOut))
	if err != nil {
		return nil, err
	}

	swapLinks := readDevMapperLinks("/dev/mapper")

	volOut, err := exec.Run(ctx, "/usr/bin/docker", "volume", "ls", "--format", "{{.Name}}\t{{.Driver}}")
	if err != nil {
		return nil, fmt.Errorf("docker volume ls: %w", err)
	}
	dockerVolumes, err := domain.ParseDockerVolumes(string(volOut))
	if err != nil {
		return nil, err
	}

	for i := range fstabMounts {
		fstabMounts[i].Source = domain.Redact(fstabMounts[i].Source)
		fstabMounts[i].Options = domain.Redact(fstabMounts[i].Options)
	}
	for i := range liveMounts {
		liveMounts[i].Source = domain.Redact(liveMounts[i].Source)
		liveMounts[i].Options = domain.RedactLines(liveMounts[i].Options)
	}

	var nftActual *domain.NftablesActual
	if prof.NftablesTable != "" {
		if !domain.IsValidNftablesTable(prof.NftablesTable) {
			return nil, fmt.Errorf("invalid nftables_table %q", prof.NftablesTable)
		}
		chain := prof.NftablesChain
		if chain == "" {
			chain = "input"
		}
		if !domain.IsValidNftablesChain(chain) {
			return nil, fmt.Errorf("invalid nftables_chain %q", chain)
		}
		family, name, ok := strings.Cut(prof.NftablesTable, " ")
		if !ok {
			return nil, fmt.Errorf("invalid nftables_table %q", prof.NftablesTable)
		}
		nftOut, err := exec.Run(ctx, "/usr/sbin/nft", "list", "table", family, name)
		if err != nil {
			return nil, fmt.Errorf("nft list table %s %s: %w", family, name, err)
		}
		parsed, err := domain.ParseNftListTable(string(nftOut), prof.NftablesTable, chain)
		if err != nil {
			nftActual = &domain.NftablesActual{
				Table:    prof.NftablesTable,
				Chain:    chain,
				RawError: domain.Redact(err.Error()),
			}
		} else {
			parsed.Rules = domain.RedactLines(parsed.Rules)
			nftActual = parsed
		}
	}

	return &domain.HostTopologySnapshot{
		Listeners:     listeners,
		Nftables:      nftActual,
		FstabMounts:   fstabMounts,
		LiveMounts:    liveMounts,
		SwapDevices:   swapDevices,
		SwapLinks:     swapLinks,
		DockerVolumes: dockerVolumes,
	}, nil
}

func readDevMapperLinks(dir string) map[string]string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make(map[string]string)
	for _, entry := range entries {
		full := filepath.Join(dir, entry.Name())
		linfo, err := os.Lstat(full)
		if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			continue
		}
		resolved, err := filepath.EvalSymlinks(full)
		if err != nil {
			continue
		}
		out[full] = resolved
	}
	return out
}
