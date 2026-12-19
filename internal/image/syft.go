package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

const (
	maxSBOMBytes = 128 << 20
	maxArtifacts = 100_000
)

type inventory struct {
	packages []models.Package
	distro   struct {
		ID        string
		Name      string
		VersionID string
	}
	source struct {
		Metadata struct{ Architecture string }
	}
}

type syftArtifact struct {
	Name, Version, Type, Language, PURL string
	Locations                           []struct{ Path string }
	// The source field can be a complex object for language packages.
	Metadata json.RawMessage
}

type syftOSMetadata struct {
	Source, SourceVersion, OriginPackage, Architecture string
}

func (s *Scanner) extractPackages(ctx context.Context) (*inventory, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "syft", s.imageRef, "-o", "json", "--quiet")
	cmd.Env = append(os.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false")
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	defer out.Close()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("syft failed: %w", err)
	}

	// Unblock a read even if a child of Syft inherited stdout. Always reap Syft,
	// including on malformed or excessive output while it is still writing.
	stop := context.AfterFunc(ctx, func() { _ = out.Close() })
	defer stop()
	inv, parseErr := readInventory(out, maxSBOMBytes, maxArtifacts)
	if err := ctx.Err(); err != nil {
		_ = cmd.Wait()
		return nil, err
	}
	if parseErr != nil && !errors.Is(parseErr, io.EOF) {
		cancel()
		_ = cmd.Wait()
		return nil, fmt.Errorf("cannot parse syft output: %w", parseErr)
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("syft failed: %w", err)
	}
	if parseErr != nil {
		return nil, fmt.Errorf("cannot parse syft output: %w", parseErr)
	}
	return inv, nil
}

// Decode one artifact at a time so the raw inventory and its decoded copy
// never need to be retained together. The byte budget also covers ignored keys.
func readInventory(r io.Reader, byteLimit int64, artifactLimit int) (*inventory, error) {
	input := &io.LimitedReader{R: r, N: byteLimit + 1}
	dec := json.NewDecoder(input)
	first, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if first != json.Delim('{') {
		return nil, fmt.Errorf("expected Syft object")
	}
	inv := new(inventory)
	seen := map[string]bool{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name := key.(string)
		if seen[name] {
			return nil, fmt.Errorf("duplicate inventory field")
		}
		switch name {
		case "artifacts":
			err = inv.readArtifacts(dec, artifactLimit)
		case "distro":
			err = dec.Decode(&inv.distro)
		case "source":
			err = dec.Decode(&inv.source)
		default:
			// Discard unrelated Syft sections without retaining a second copy.
			err = dec.Decode(&discardJSON{})
			if err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		seen[name] = true
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF || input.N == 0 {
		return nil, fmt.Errorf("trailing or oversized Syft output (limit %d bytes)", byteLimit)
	}
	if !seen["artifacts"] {
		return nil, fmt.Errorf("missing artifacts array")
	}
	if !safeFields(128, inv.distro.ID, inv.distro.Name, inv.distro.VersionID, inv.source.Metadata.Architecture) {
		return nil, fmt.Errorf("invalid OS metadata")
	}
	return inv, nil
}

type discardJSON struct{}

func (*discardJSON) UnmarshalJSON([]byte) error { return nil }

func (inv *inventory) readArtifacts(dec *json.Decoder, limit int) error {
	start, err := dec.Token()
	if err != nil || start != json.Delim('[') {
		return fmt.Errorf("expected artifacts array")
	}
	for n := 0; dec.More(); n++ {
		if n >= limit {
			return fmt.Errorf("Syft artifact limit (%d) exceeded", limit)
		}
		var a syftArtifact
		if err := dec.Decode(&a); err != nil {
			return err
		}
		eco := mapSyftType(a.Type, a.Language)
		if eco == "" {
			continue
		}
		pkg := models.Package{Name: a.Name, Version: a.Version, Ecosystem: eco, PURL: a.PURL, Kind: "application"}
		if len(a.Locations) > 0 {
			pkg.FilePath = a.Locations[0].Path
		}
		switch eco {
		case models.EcosystemDEB, models.EcosystemAPK, models.EcosystemRPM:
			pkg.Kind = "os"
			var meta syftOSMetadata
			if len(a.Metadata) > 0 {
				if err := json.Unmarshal(a.Metadata, &meta); err != nil {
					return fmt.Errorf("invalid OS package metadata: %w", err)
				}
			}
			pkg.Architecture = meta.Architecture
			pkg.Origin = pkg.Name
			if eco == models.EcosystemDEB {
				if meta.Source != "" {
					pkg.Origin = meta.Source
				}
				pkg.SourceVersion = meta.SourceVersion
			} else if eco == models.EcosystemAPK && meta.OriginPackage != "" {
				pkg.Origin = meta.OriginPackage
			}
		}
		if pkg.Name == "" || pkg.Version == "" {
			if pkg.Kind == "os" {
				return fmt.Errorf("OS package missing name or version")
			}
			continue
		}
		if !safeFields(4096, pkg.Name, pkg.Version, pkg.FilePath, pkg.PURL) || !safeFields(256, pkg.Origin, pkg.SourceVersion, pkg.Architecture) {
			return fmt.Errorf("invalid package metadata")
		}
		inv.packages = append(inv.packages, pkg)
	}
	_, err = dec.Token()
	return err
}

func safeFields(limit int, fields ...string) bool {
	for _, field := range fields {
		if len(field) > limit || strings.IndexFunc(field, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}
