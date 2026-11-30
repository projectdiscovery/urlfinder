package runner

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/urlfinder/pkg/agent"
	src "github.com/projectdiscovery/urlfinder/pkg/source"
	fileutil "github.com/projectdiscovery/utils/file"
)

// createProviderConfigYAML marshals the input map to the given location on the disk
func createProviderConfigYAML(configFilePath string) error {
	// the config directory does not exist on a first run
	if err := os.MkdirAll(filepath.Dir(configFilePath), 0o755); err != nil {
		return err
	}
	configFile, err := os.Create(configFilePath)
	if err != nil {
		return err
	}
	defer func() {
		_ = configFile.Close()
	}()

	sourcesRequiringApiKeysMap := make(map[string][]string)
	for _, source := range agent.AllSources {
		if source.KeyRequirement() != src.NoKey {
			sourceName := source.Name()
			sourcesRequiringApiKeysMap[sourceName] = []string{}
		}
	}

	return yaml.NewEncoder(configFile).Encode(sourcesRequiringApiKeysMap)
}

// UnmarshalFrom writes the marshaled yaml config to disk
func UnmarshalFrom(file string) error {
	reader, err := fileutil.SubstituteConfigFromEnvVars(file)
	if err != nil {
		return err
	}

	sourceApiKeysMap := map[string][]string{}
	err = yaml.NewDecoder(reader).Decode(sourceApiKeysMap)
	for _, source := range agent.AllSources {
		sourceName := (source.Name())
		apiKeys := sourceApiKeysMap[sourceName]
		if source.KeyRequirement() != src.NoKey && len(apiKeys) > 0 {
			gologger.Debug().Msgf("API key(s) found for %s.", sourceName)
			source.AddApiKeys(apiKeys)
		}
	}
	return err
}
