package file

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	sops "github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	"github.com/getsops/sops/v3/cmd/sops/common"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/version"
)

type File struct {
	Encrypted bool
	cipher    aes.Cipher
	config    *config.Config
	store     common.Store
	tree      *sops.Tree
}

func Load(filePath string) (*File, error) {
	configFile, err := config.FindConfigFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("cannot find config file for path %q: %w", filePath, err)
	}

	config, err := config.LoadCreationRuleForFile(configFile, filePath, nil)
	if err != nil {
		return nil, fmt.Errorf("cannot load config file at path %q: %w", filePath, err)
	}

	fileBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("cannot read input file: %w", err)
	}

	fs := File{
		cipher: aes.NewCipher(),
		store:  common.DefaultStoreForPath(filePath),
		config: config,
	}

	tree, err := fs.store.LoadEncryptedFile(fileBytes)
	if err == nil && tree.Metadata.Version != "" {
		fs.Encrypted = true
	} else {
		branches, err := fs.store.LoadPlainFile(fileBytes)
		if err != nil {
			return nil, fmt.Errorf("cannot load plain file %s: %w", filePath, err)
		}

		tree = sops.Tree{
			Metadata: sops.Metadata{
				KeyGroups:         config.KeyGroups,
				EncryptedSuffix:   config.EncryptedSuffix,
				EncryptedRegex:    config.EncryptedRegex,
				UnencryptedRegex:  config.UnencryptedRegex,
				UnencryptedSuffix: config.UnencryptedSuffix,
				Version:           version.Version,
				ShamirThreshold:   config.ShamirThreshold,
				LastModified:      time.Now().UTC(),
			},
			Branches: branches,
			FilePath: filePath,
		}

		fs.Encrypted = false
	}

	fs.tree = &tree
	fs.tree.FilePath = filePath

	return &fs, nil
}

// HasEncryptableContent reports whether the tree contains any key that sops
// would actually encrypt under the file's encrypted_regex / encrypted_suffix
// rules. Returns true when no positive inclusion rule is configured, which
// preserves the existing default of encrypting everything.
func (fs *File) HasEncryptableContent() bool {
	encRegex := fs.tree.Metadata.EncryptedRegex
	encSuffix := fs.tree.Metadata.EncryptedSuffix

	if encRegex == "" && encSuffix == "" {
		return true
	}

	var re *regexp.Regexp
	if encRegex != "" {
		compiled, err := regexp.Compile(encRegex)
		if err != nil {
			return true
		}
		re = compiled
	}

	for _, branch := range fs.tree.Branches {
		if branchHasMatchingKey(branch, re, encSuffix) {
			return true
		}
	}
	return false
}

func branchHasMatchingKey(branch sops.TreeBranch, re *regexp.Regexp, suffix string) bool {
	for _, item := range branch {
		if key, ok := item.Key.(string); ok {
			if re != nil && re.MatchString(key) {
				return true
			}
			if suffix != "" && strings.HasSuffix(key, suffix) {
				return true
			}
		}
		if valueHasMatchingKey(item.Value, re, suffix) {
			return true
		}
	}
	return false
}

// valueHasMatchingKey descends into nested maps and lists, since sops encrypts
// matching keys wherever they sit, including inside list items.
func valueHasMatchingKey(value interface{}, re *regexp.Regexp, suffix string) bool {
	switch v := value.(type) {
	case sops.TreeBranch:
		return branchHasMatchingKey(v, re, suffix)
	case []interface{}:
		for _, el := range v {
			if valueHasMatchingKey(el, re, suffix) {
				return true
			}
		}
	}
	return false
}

// IdentifySecretFiles returns a list of all files in the given directory that
func IdentifySecretFiles(directory string, secretRegexp string) ([]string, error) {
	fileMatcher, err := regexp.Compile(secretRegexp)
	if err != nil {
		return nil, fmt.Errorf("invalid secret-regexp (%q): %w", secretRegexp, err)
	}

	var secretFiles []string

	err = filepath.WalkDir(directory, func(filePath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// don't treat directories as secret files
		if d.IsDir() {
			return nil
		}

		if !fileMatcher.MatchString(filePath) {
			return nil
		}

		secretFiles = append(secretFiles, filePath)

		return nil
	})
	switch {
	default:
		return nil, fmt.Errorf("cannot walk directory %q: %w", directory, err)
	case os.IsNotExist(err):
		return nil, fmt.Errorf("directory %q does not exist", directory)
	case errors.Is(err, nil):
		return secretFiles, nil
	}
}
