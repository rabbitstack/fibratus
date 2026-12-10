/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
 * Copyright 2026 by Mostafa Moradian
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/aggregator"
	"github.com/rabbitstack/fibratus/pkg/aggregator/transformers"
	removet "github.com/rabbitstack/fibratus/pkg/aggregator/transformers/remove"
	renamet "github.com/rabbitstack/fibratus/pkg/aggregator/transformers/rename"
	replacet "github.com/rabbitstack/fibratus/pkg/aggregator/transformers/replace"
	tagst "github.com/rabbitstack/fibratus/pkg/aggregator/transformers/tags"
	trimt "github.com/rabbitstack/fibratus/pkg/aggregator/transformers/trim"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	mailsender "github.com/rabbitstack/fibratus/pkg/alertsender/mail"
	slacksender "github.com/rabbitstack/fibratus/pkg/alertsender/slack"
	"github.com/rabbitstack/fibratus/pkg/outputs"
	"github.com/rabbitstack/fibratus/pkg/outputs/amqp"
	"github.com/rabbitstack/fibratus/pkg/outputs/console"
	"github.com/rabbitstack/fibratus/pkg/outputs/elasticsearch"
	"github.com/rabbitstack/fibratus/pkg/outputs/http"
	"github.com/rabbitstack/fibratus/pkg/util/log"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

const (
	capFile    = "cap.file"
	configFile = "config-file"
)

// BaseConfig stores configuration options that are platform-neutral.
type BaseConfig struct {
	// EventSource stores options for fine-tuning the event source.
	EventSource EventSourceConfig `json:"eventsource" yaml:"eventsource"`

	// Filament contains filament settings.
	Filament FilamentConfig `json:"filament" yaml:"filament"`

	// API stores global HTTP API preferences.
	API APIConfig `json:"api" yaml:"api"`

	// Output stores the currently active output configuration.
	Output outputs.Config

	// Aggregator stores event aggregator configuration.
	Aggregator aggregator.Config `json:"aggregator" yaml:"aggregator"`

	// Log contains logging configuration.
	Log log.Config `json:"logging" yaml:"logging"`

	// Transformers stores transformer configurations.
	Transformers []transformers.Config

	// Alertsenders stores alert sender configurations.
	Alertsenders []alertsender.Config

	// Filters contains filter and rule definitions.
	Filters *Filters `json:"filters" yaml:"filters"`

	// CapFile is the path to the capture file.
	CapFile string

	flags *pflag.FlagSet
	viper *viper.Viper
	opts  *Options
}

// Options determines which config flags are toggled depending on the command type.
type Options struct {
	capture  bool
	replay   bool
	run      bool
	sensor   bool
	list     bool
	stats    bool
	validate bool
}

// Option configures the command-specific configuration surface.
type Option func(*Options)

// WithCapture determines whether the capture command is executed.
func WithCapture() Option { return func(o *Options) { o.capture = true } }

// WithReplay determines whether the replay command is executed.
func WithReplay() Option { return func(o *Options) { o.replay = true } }

// WithRun determines whether the run command is executed.
func WithRun() Option { return func(o *Options) { o.run = true } }

// WithSensor determines whether the sensor command is executed.
func WithSensor() Option { return func(o *Options) { o.sensor = true } }

// WithList determines whether the list command is executed.
func WithList() Option { return func(o *Options) { o.list = true } }

// WithStats determines whether the stats command is executed.
func WithStats() Option { return func(o *Options) { o.stats = true } }

// WithValidate determines whether the validate command is executed.
func WithValidate() Option { return func(o *Options) { o.validate = true } }

// newWithOpts builds a new base configuration store from files, environment variables, and flags.
func newWithOpts(options ...Option) BaseConfig {
	opts := &Options{}
	for _, option := range options {
		option(opts)
	}

	v := viper.New()
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))

	c := BaseConfig{
		EventSource: EventSourceConfig{},
		Filament:    FilamentConfig{},
		API:         APIConfig{},
		Aggregator:  aggregator.Config{},
		Log:         log.Config{},
		Filters:     &Filters{},
		flags:       new(pflag.FlagSet),
		viper:       v,
		opts:        opts,
	}

	if opts.run || opts.replay {
		aggregator.AddFlags(c.flags)
		console.AddFlags(c.flags)
		amqp.AddFlags(c.flags)
		elasticsearch.AddFlags(c.flags)
		http.AddFlags(c.flags)
		removet.AddFlags(c.flags)
		replacet.AddFlags(c.flags)
		renamet.AddFlags(c.flags)
		trimt.AddFlags(c.flags)
		tagst.AddFlags(c.flags)
	}
	if opts.run || opts.replay || opts.sensor {
		mailsender.AddFlags(c.flags)
		slacksender.AddFlags(c.flags)
	}

	c.addFlags()

	return c
}

// MustViperize adds the configuration flags to the Cobra command.
func (c *BaseConfig) MustViperize(cmd *cobra.Command) {
	cmd.PersistentFlags().AddFlagSet(c.flags)
	if err := c.viper.BindPFlags(cmd.PersistentFlags()); err != nil {
		panic(err)
	}
	if c.opts.capture || c.opts.replay {
		if err := cmd.MarkPersistentFlagRequired(capFile); err != nil {
			panic(err)
		}
	}
}

// init initializes the configuration state from Viper and
// loads/decodes output, transformer and alert sender configs.
func (c *BaseConfig) init() error {
	c.initFromViper()

	if !c.opts.run && !c.opts.replay && !c.opts.sensor {
		return nil
	}

	// the sensor raises alerts but doesn't ship events to the outputs
	if !c.opts.sensor {
		if err := c.TryLoadOutput(); err != nil {
			return err
		}
		if err := c.TryLoadTransformers(); err != nil {
			return err
		}
	}
	if err := c.TryLoadAlertSenders(); err != nil {
		return err
	}

	return nil
}

func (c *BaseConfig) initFromViper() {
	c.EventSource.initFromViper(c.viper)
	c.Filament.initFromViper(c.viper)
	c.API.initFromViper(c.viper)
	c.Aggregator.InitFromViper(c.viper)
	c.Log.InitFromViper(c.viper)
	c.Filters.initFromViper(c.viper)
	c.CapFile = c.viper.GetString(capFile)
}

// GetConfigFile gets the path of the configuration file from Viper value.
func (c *BaseConfig) GetConfigFile() string { return c.viper.GetString(configFile) }

// GetFilters returns all rule filters loaded into the engine.
func (c *BaseConfig) GetFilters() []*FilterConfig {
	if c.Filters == nil {
		return nil
	}
	return c.Filters.filters
}

// TryLoadFile attempts to load the configuration file from specified path on the file system.
func (c *BaseConfig) TryLoadFile(file string) error {
	c.viper.SetConfigFile(file)
	return c.viper.ReadInConfig()
}

// Validate ensures that all configuration options provided by user have the expected values. It returns
// a list of validation errors prefixed with the offending configuration property/flag.
func (c *BaseConfig) Validate() error {
	// we'll first validate the structure and values of the config file
	file := c.viper.GetString(configFile)
	var out any
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}

	switch filepath.Ext(file) {
	case ".yaml", ".yml":
		err = yaml.Unmarshal(b, &out)
	case ".json":
		err = json.Unmarshal(b, &out)
	default:
		return fmt.Errorf("%s is not a supported config file extension", filepath.Ext(file))
	}
	if err != nil {
		return fmt.Errorf("couldn't read the config file: %v", err)
	}

	// validate config file content
	valid, errs := validate(configSchema, out)
	if !valid || len(errs) > 0 {
		return fmt.Errorf("invalid config: %v", multierror.Wrap(errs...))
	}

	// now validate the Viper config flags
	valid, errs = validate(configSchema, c.viper.AllSettings())
	if !valid || len(errs) > 0 {
		return fmt.Errorf("invalid config: %v", multierror.Wrap(errs...))
	}

	return nil
}

func (c *BaseConfig) IsCaptureSet() bool  { return c.CapFile != "" }
func (c *BaseConfig) IsFilamentSet() bool { return c.Filament.Name != "" }
func (c *BaseConfig) ConfigExists() bool  { _, err := os.Stat(c.File()); return err == nil }
func (c *BaseConfig) File() string        { return c.viper.GetString(configFile) }

func (c *BaseConfig) addFlags() {
	c.flags.String(configFile, configFilePath, "Indicates the location of the configuration file")
	if c.opts.run || c.opts.replay || c.opts.validate {
		c.flags.StringP(filamentName, "f", "", "Specifies the filament to execute")
	}
	if c.opts.sensor || c.opts.validate {
		c.flags.Bool(rulesEnabled, true, "Indicates if the rule engine is enabled and rules loaded")
		c.flags.StringSlice(rulesFromPaths, rulesPaths, "Comma-separated list of rules files")
		c.flags.StringSlice(macrosFromPaths, macrosPaths, "Comma-separated list of macro files")
		c.flags.StringSlice(rulesFromURLs, nil, "Comma-separated list of rules URL resources")
		c.flags.Bool(matchAll, true, "Indicates if the match all strategy is enabled for the rule engine")
	}
	if c.opts.capture {
		c.flags.StringP(capFile, "o", "", "The path of the output cap file")
	}
	if c.opts.replay {
		c.flags.StringP(capFile, "k", "", "The path of the input cap file")
	}
	if c.opts.run || c.opts.replay || c.opts.list || c.opts.validate {
		c.flags.String(filamentPath, filamentsPaths, "Denotes the directory where filaments are located")
	}
	if c.opts.run || c.opts.sensor || c.opts.replay || c.opts.capture || c.opts.stats {
		c.flags.String(transport, apiTransport, "Specifies the underlying transport protocol for the API HTTP server")
		c.flags.Duration(timeout, 15*time.Second, "Determines the timeout for the API server responses")
	}
	c.Log.AddFlags(c.flags)
	c.EventSource.AddFlags(c.flags)
}
