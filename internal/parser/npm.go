package parser

import (
	"bufio"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	"go.yaml.in/yaml/v3"
)

// NpmLockParser parses package-lock.json files (v2 and v3 format).
type NpmLockParser struct{}

func init() {
	Register("package-lock.json", func() Parser { return &NpmLockParser{} })
	Register("yarn.lock", func() Parser { return &YarnLockParser{} })
	Register("pnpm-lock.yaml", func() Parser { return &PnpmLockParser{} })
}

type npmLockfile struct {
	Packages     map[string]npmPackage `json:"packages"`
	Dependencies map[string]npmDep     `json:"dependencies"` // v1 format
}

type npmPackage struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Name                 string            `json:"name"`
	Link                 bool              `json:"link"`
	Version              string            `json:"version"`
	Dev                  bool              `json:"dev"`
	License              interface{}       `json:"license"`   // Can be string or {"type":"MIT"}
	Integrity            string            `json:"integrity"` // Subresource integrity hash
	Resolved             string            `json:"resolved"`  // Registry URL
}

type npmDep struct {
	Version      string            `json:"version"`
	Integrity    string            `json:"integrity"`
	Resolved     string            `json:"resolved"`
	Requires     map[string]string `json:"requires"`
	Dependencies map[string]npmDep `json:"dependencies"` // nested = transitive
}

func publicNPM(resolved string) bool {
	if resolved == "" {
		return true
	}
	u, err := url.Parse(resolved)
	return err == nil && u.Scheme == "https" && u.User == nil && (u.Host == "registry.npmjs.org" || u.Host == "registry.yarnpkg.com")
}

func (p *NpmLockParser) Parse(r io.Reader, filePath string) ([]models.Package, error) {
	var lock npmLockfile
	if err := json.NewDecoder(r).Decode(&lock); err != nil {
		return nil, err
	}

	// Hoisted transitive dependencies can live at depth one. Prefer the
	// root's declared dependencies and fall back to path depth for older locks.
	if len(lock.Packages) > 0 {
		root := lock.Packages[""]
		directNames := map[string]bool{}
		for _, group := range []map[string]string{root.Dependencies, root.DevDependencies, root.OptionalDependencies, root.PeerDependencies} {
			for name := range group {
				directNames[name] = true
			}
		}
		var packages []models.Package
		for path, pkg := range lock.Packages {
			if path == "" {
				continue
			}
			name := path
			if idx := strings.LastIndex(path, "node_modules/"); idx != -1 {
				name = path[idx+len("node_modules/"):]
			}
			if pkg.Version == "" {
				continue
			}
			indirect := strings.Count(path, "node_modules/") > 1 || (len(directNames) > 0 && !directNames[name])
			if pkg.Name != "" {
				name = pkg.Name
			}
			packages = append(packages, models.Package{
				Name:                name,
				Version:             pkg.Version,
				RegistryUnavailable: pkg.Link || !strings.Contains(path, "node_modules/") || !publicNPM(pkg.Resolved),
				Ecosystem:           models.EcosystemNpm,
				FilePath:            filePath,
				Indirect:            indirect,
				License:             extractNpmLicense(pkg.License),
				Integrity:           pkg.Integrity,
			})
		}
		return packages, nil
	}

	// v1 fallback: use "dependencies" (nested tree structure)
	var packages []models.Package
	var walkDeps func(deps map[string]npmDep, indirect bool)
	walkDeps = func(deps map[string]npmDep, indirect bool) {
		for name, dep := range deps {
			if dep.Version == "" {
				continue
			}
			packages = append(packages, models.Package{
				Name:                name,
				Version:             dep.Version,
				RegistryUnavailable: !publicNPM(dep.Resolved),
				Ecosystem:           models.EcosystemNpm,
				FilePath:            filePath,
				Indirect:            indirect,
				Integrity:           dep.Integrity,
			})
			if dep.Dependencies != nil {
				walkDeps(dep.Dependencies, true)
			}
		}
	}
	walkDeps(lock.Dependencies, false)

	return packages, nil
}

// extractNpmLicense extracts a license string from the npm "license" field,
// which can be a string or an object like {"type": "MIT"}.
func extractNpmLicense(v interface{}) string {
	switch lic := v.(type) {
	case string:
		return lic
	case map[string]interface{}:
		if t, ok := lic["type"].(string); ok {
			return t
		}
	}
	return ""
}

// YarnLockParser parses yarn.lock files (v1 format).
type YarnLockParser struct{}

// yarnEntryRegex matches entries like: "package@^1.0.0": and "@scope/pkg@^1.0.0":
var yarnEntryRegex = regexp.MustCompile(`^"?((?:@[^@/\s]+/)?[^@\s]+)@[^"]*"?:`)
var yarnVersionRegex = regexp.MustCompile(`^\s+version\s+"?([^"\s]+)"?`)

func (p *YarnLockParser) Parse(r io.Reader, filePath string) ([]models.Package, error) {
	var packages []models.Package
	scanner := bufio.NewScanner(r)
	// Increase buffer size for large lock files
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	var currentName string
	lastIndex := -1

	for scanner.Scan() {
		line := scanner.Text()

		// Skip comments and empty lines
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}

		// Check for package entry
		if matches := yarnEntryRegex.FindStringSubmatch(line); len(matches) >= 2 {
			currentName = matches[1]
			lastIndex = -1
			continue
		}

		if resolved, ok := strings.CutPrefix(strings.TrimSpace(line), "resolved "); ok && lastIndex >= 0 {
			packages[lastIndex].RegistryUnavailable = !publicNPM(strings.Trim(resolved, "\""))
			continue
		}
		// Check for version line
		if currentName != "" {
			if matches := yarnVersionRegex.FindStringSubmatch(line); len(matches) >= 2 {
				packages = append(packages, models.Package{
					Name:      currentName,
					Version:   matches[1],
					Ecosystem: models.EcosystemNpm,
					FilePath:  filePath,
				})
				lastIndex = len(packages) - 1
				currentName = ""
			}
		}
	}

	return packages, scanner.Err()
}

// PnpmLockParser parses pnpm-lock.yaml files.
type PnpmLockParser struct{}

type pnpmLockfile struct {
	Packages map[string]interface{} `yaml:"packages"`
}

// pnpmKeyRegex matches keys like: /express@4.18.2, express@4.18.2 and
// scoped packages such as /@babel/core@7.23.0.
var pnpmKeyRegex = regexp.MustCompile(`^/?((?:@[^/@\s]+/)?[^@\s]+)@(.+)$`)

func (p *PnpmLockParser) Parse(r io.Reader, filePath string) ([]models.Package, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	var lock pnpmLockfile
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	var packages []models.Package
	for key, metadata := range lock.Packages {
		matches := pnpmKeyRegex.FindStringSubmatch(key)
		if len(matches) >= 3 {
			version, _, _ := strings.Cut(matches[2], "(")
			meta, _ := metadata.(map[string]any)
			resolution, _ := meta["resolution"].(map[string]any)
			tarball, _ := resolution["tarball"].(string)
			packages = append(packages, models.Package{
				Name:                matches[1],
				Version:             version,
				RegistryUnavailable: !publicNPM(tarball),
				Ecosystem:           models.EcosystemNpm,
				FilePath:            filePath,
			})
		}
	}

	return packages, nil
}
