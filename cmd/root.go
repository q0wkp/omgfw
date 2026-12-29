package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/app"
	"github.com/q0wkp/omgfw/analyzer/tcp"
	"github.com/q0wkp/omgfw/analyzer/udp"
	"github.com/q0wkp/omgfw/apps"
	"github.com/q0wkp/omgfw/engine"
	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/modifier"
	modUDP "github.com/q0wkp/omgfw/modifier/udp"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	appLogo = `
omgfw: oh-my-grokking-firewall
`
	appDesc    = "Network filtering and analysis for a quarantine gateway"
	appAuthors = "Aperture Internet Laboratory <https://github.com/apernet>"

	appLogLevelEnv  = "OMGFW_LOG_LEVEL"
	appLogFormatEnv = "OMGFW_LOG_FORMAT"
)

var logger *zap.Logger

// Flags
var (
	cfgFile   string
	logLevel  string
	logFormat string
	checkOnly bool
)

var rootCmd = &cobra.Command{
	Use:   "omgfw [flags] rule_file",
	Short: appDesc,
	Args:  cobra.ExactArgs(1),
	Run:   runMain,
}

var logLevelMap = map[string]zapcore.Level{
	"debug": zapcore.DebugLevel,
	"info":  zapcore.InfoLevel,
	"warn":  zapcore.WarnLevel,
	"error": zapcore.ErrorLevel,
}

var logFormatMap = map[string]zapcore.EncoderConfig{
	"console": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.CapitalColorLevelEncoder,
		EncodeTime:     zapcore.RFC3339TimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
	"json": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.EpochMillisTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
}

// Analyzers & modifiers

// analyzers are those that need no configuration; analyzersWith adds the rest.
var analyzers = []analyzer.Analyzer{
	&app.OpeningAnalyzer{},
	&tcp.FETAnalyzer{},
	&tcp.HTTPAnalyzer{},
	&tcp.SocksAnalyzer{},
	&tcp.SSHAnalyzer{},
	&tcp.StreamAnalyzer{},
	&tcp.TLSAnalyzer{},
	&tcp.TLSProxyAnalyzer{},
	&tcp.TrojanAnalyzer{},
	&udp.AmneziaWGAnalyzer{},
	&udp.DNSAnalyzer{},
	&udp.FETAnalyzer{},
	&udp.OpenVPNAnalyzer{},
	&udp.QUICAnalyzer{},
	&udp.TunnelAnalyzer{},
	&udp.QUICProxyAnalyzer{},
	&udp.WireGuardAnalyzer{},
}

var modifiers = []modifier.Modifier{
	&modUDP.DNSModifier{},
}

func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	initFlags()
	cobra.OnInitialize(initConfig)
	cobra.OnInitialize(initLogger) // initLogger must come after initConfig as it depends on config
}

func initFlags() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file")
	rootCmd.PersistentFlags().StringVarP(&logLevel, "log-level", "l", envOrDefaultString(appLogLevelEnv, "info"), "log level")
	rootCmd.PersistentFlags().StringVarP(&logFormat, "log-format", "f", envOrDefaultString(appLogFormatEnv, "console"), "log format")
	rootCmd.Flags().BoolVar(&checkOnly, "check", false, "check that the rule file is valid, then exit; needs no privileges")
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
		viper.SupportedExts = append([]string{"yaml", "yml"}, viper.SupportedExts...)
		viper.AddConfigPath(".")
		viper.AddConfigPath("$HOME/.omgfw")
		viper.AddConfigPath("/etc/omgfw")
	}
}

func initLogger() {
	level, ok := logLevelMap[strings.ToLower(logLevel)]
	if !ok {
		fmt.Printf("unsupported log level: %s\n", logLevel)
		os.Exit(1)
	}
	enc, ok := logFormatMap[strings.ToLower(logFormat)]
	if !ok {
		fmt.Printf("unsupported log format: %s\n", logFormat)
		os.Exit(1)
	}
	c := zap.Config{
		Level:             zap.NewAtomicLevelAt(level),
		DisableCaller:     true,
		DisableStacktrace: true,
		Encoding:          strings.ToLower(logFormat),
		EncoderConfig:     enc,
		OutputPaths:       []string{"stderr"},
		ErrorOutputPaths:  []string{"stderr"},
	}
	var err error
	logger, err = c.Build()
	if err != nil {
		fmt.Printf("failed to initialize logger: %s\n", err)
		os.Exit(1)
	}
}

type cliConfig struct {
	IO      cliConfigIO      `mapstructure:"io"`
	Workers cliConfigWorkers `mapstructure:"workers"`
	Ruleset cliConfigRuleset `mapstructure:"ruleset"`
	Apps    cliConfigApps    `mapstructure:"apps"`
	// Monitor: no rule blocks, drops or modifies; what it would have done is logged.
	Monitor bool `mapstructure:"monitor"`
}

type cliConfigIO struct {
	QueueSize   uint32 `mapstructure:"queueSize"`
	ReadBuffer  int    `mapstructure:"rcvBuf"`
	WriteBuffer int    `mapstructure:"sndBuf"`
	Local       bool   `mapstructure:"local"`
	RST         bool   `mapstructure:"rst"`
	// Interfaces: only packets coming from or going to one of these are inspected.
	// Empty: all interfaces.
	Interfaces []string `mapstructure:"interfaces"`
	// FailClosed: while the program is not running, the packets it would inspect
	// are dropped instead of passing uninspected.
	FailClosed bool `mapstructure:"failClosed"`
}

type cliConfigWorkers struct {
	Count                      int `mapstructure:"count"`
	QueueSize                  int `mapstructure:"queueSize"`
	TCPMaxBufferedPagesTotal   int `mapstructure:"tcpMaxBufferedPagesTotal"`
	TCPMaxBufferedPagesPerConn int `mapstructure:"tcpMaxBufferedPagesPerConn"`
	TCPMaxStreams              int `mapstructure:"tcpMaxStreams"`
	UDPMaxStreams              int `mapstructure:"udpMaxStreams"`
}

type cliConfigRuleset struct {
	GeoIp   string `mapstructure:"geoip"`
	GeoSite string `mapstructure:"geosite"`
}

type cliConfigApps struct {
	// Tables: directories with more tables of applications, read after those that come with the program.
	Tables []string `mapstructure:"tables"`
	// Addresses: a file of current addresses that another program keeps up. It is read again when it changes.
	Addresses string `mapstructure:"addresses"`
}

// analyzersWith returns all analyzers, the tables of applications read anew. What tracker knows of the devices
// stays when the rules are read again.
func analyzersWith(config cliConfigApps, tracker *apps.Tracker) ([]analyzer.Analyzer, error) {
	tables, current, err := appsOf(config.Tables, config.Addresses)
	if err != nil {
		return nil, fmt.Errorf("failed to load the tables of applications: %w", err)
	}
	a := app.New(tables, current)
	a.Tracker = tracker
	return append(slices.Clone(analyzers), a), nil
}

func (c *cliConfig) fillLogger(config *engine.Config) error {
	config.Logger = &engineLogger{}
	return nil
}

func (c *cliConfig) fillIO(config *engine.Config) error {
	nfio, err := io.NewNFQueuePacketIO(io.NFQueuePacketIOConfig{
		QueueSize:   c.IO.QueueSize,
		ReadBuffer:  c.IO.ReadBuffer,
		WriteBuffer: c.IO.WriteBuffer,
		Local:       c.IO.Local,
		RST:         c.IO.RST,
		Interfaces:  c.IO.Interfaces,
		FailClosed:  c.IO.FailClosed,
	})
	if err != nil {
		return configError{Field: "io", Err: err}
	}
	config.IO = nfio
	return nil
}

func (c *cliConfig) fillWorkers(config *engine.Config) error {
	config.Workers = c.Workers.Count
	config.WorkerQueueSize = c.Workers.QueueSize
	config.WorkerTCPMaxBufferedPagesTotal = c.Workers.TCPMaxBufferedPagesTotal
	config.WorkerTCPMaxBufferedPagesPerConn = c.Workers.TCPMaxBufferedPagesPerConn
	config.WorkerTCPMaxStreams = c.Workers.TCPMaxStreams
	config.WorkerUDPMaxStreams = c.Workers.UDPMaxStreams
	return nil
}

func (c *cliConfig) fillMonitor(config *engine.Config) error {
	config.Monitor = c.Monitor
	return nil
}

// Config validates the fields and returns a ready-to-use engine config.
// This does not include the ruleset.
func (c *cliConfig) Config() (*engine.Config, error) {
	engineConfig := &engine.Config{}
	fillers := []func(*engine.Config) error{
		c.fillLogger,
		c.fillIO,
		c.fillWorkers,
		c.fillMonitor,
	}
	for _, f := range fillers {
		if err := f(engineConfig); err != nil {
			return nil, err
		}
	}
	return engineConfig, nil
}

// checkRules compiles a rule file as a run would, without touching the network.
// It returns the number of rules.
func checkRules(file string, config cliConfig) (int, error) {
	rawRs, err := ruleset.ExprRulesFromYAML(file)
	if err != nil {
		return 0, fmt.Errorf("failed to load rules: %w", err)
	}
	ans, err := analyzersWith(config.Apps, apps.NewTracker())
	if err != nil {
		return 0, err
	}
	_, err = ruleset.CompileExprRules(rawRs, ans, modifiers, &ruleset.BuiltinConfig{
		Logger:          &rulesetLogger{},
		GeoSiteFilename: config.Ruleset.GeoSite,
		GeoIpFilename:   config.Ruleset.GeoIp,
	})
	if err != nil {
		return 0, fmt.Errorf("failed to compile rules: %w", err)
	}
	return len(rawRs), nil
}

func runMain(cmd *cobra.Command, args []string) {
	// Config
	if err := viper.ReadInConfig(); err != nil {
		// A check without --config does not need one
		if !checkOnly || cfgFile != "" {
			logger.Fatal("failed to read config", zap.Error(err))
		}
	}
	var config cliConfig
	if err := viper.Unmarshal(&config); err != nil {
		logger.Fatal("failed to parse config", zap.Error(err))
	}
	if checkOnly {
		n, err := checkRules(args[0], config)
		if err != nil {
			logger.Fatal("the rule file is not valid", zap.String("file", args[0]), zap.Error(err))
		}
		logger.Info("the rule file is valid", zap.String("file", args[0]), zap.Int("rules", n))
		return
	}
	engineConfig, err := config.Config()
	if err != nil {
		logger.Fatal("failed to parse config", zap.Error(err))
	}
	defer engineConfig.IO.Close() // Make sure to close IO on exit

	// Ruleset
	rawRs, err := ruleset.ExprRulesFromYAML(args[0])
	if err != nil {
		logger.Fatal("failed to load rules", zap.Error(err))
	}
	rsConfig := &ruleset.BuiltinConfig{
		Logger:               &rulesetLogger{},
		GeoSiteFilename:      config.Ruleset.GeoSite,
		GeoIpFilename:        config.Ruleset.GeoIp,
		ProtectedDialContext: engineConfig.IO.ProtectedDialContext,
	}
	tracker := apps.NewTracker()
	ans, err := analyzersWith(config.Apps, tracker)
	if err != nil {
		logger.Fatal("failed to load rules", zap.Error(err))
	}
	rs, err := ruleset.CompileExprRules(rawRs, ans, modifiers, rsConfig)
	if err != nil {
		logger.Fatal("failed to compile rules", zap.Error(err))
	}
	engineConfig.Ruleset = rs

	// Engine
	en, err := engine.NewEngine(*engineConfig)
	if err != nil {
		logger.Fatal("failed to initialize engine", zap.Error(err))
	}

	// Signal handling
	ctx, cancelFunc := context.WithCancel(context.Background())
	go func() {
		// Graceful shutdown
		shutdownChan := make(chan os.Signal, 1)
		signal.Notify(shutdownChan, os.Interrupt, syscall.SIGTERM)
		<-shutdownChan
		logger.Info("shutting down gracefully...")
		cancelFunc()
	}()
	go func() {
		// Rule reload
		reloadChan := make(chan os.Signal, 1)
		signal.Notify(reloadChan, syscall.SIGHUP)
		for {
			<-reloadChan
			logger.Info("reloading rules")
			rawRs, err := ruleset.ExprRulesFromYAML(args[0])
			if err != nil {
				logger.Error("failed to load rules, using old rules", zap.Error(err))
				continue
			}
			ans, err := analyzersWith(config.Apps, tracker)
			if err != nil {
				logger.Error("failed to load rules, using old rules", zap.Error(err))
				continue
			}
			rs, err := ruleset.CompileExprRules(rawRs, ans, modifiers, rsConfig)
			if err != nil {
				logger.Error("failed to compile rules, using old rules", zap.Error(err))
				continue
			}
			err = en.UpdateRuleset(rs)
			if err != nil {
				logger.Error("failed to update ruleset", zap.Error(err))
			} else {
				logger.Info("rules reloaded")
			}
		}
	}()

	go reportUninspected(ctx, en, engineConfig.IO)

	logger.Info("engine started",
		zap.Bool("monitor", config.Monitor),
		zap.Strings("interfaces", config.IO.Interfaces),
		zap.Bool("failClosed", config.IO.FailClosed))
	logger.Info("engine exited", zap.Error(en.Run(ctx)))
}

// What was not inspected is looked at every uninspectedCheck and told in at most
// one line every uninspectedInterval: the first loss within seconds, a loss that
// goes on once a minute.
const (
	uninspectedCheck    = 5 * time.Second
	uninspectedInterval = time.Minute
)

// reportUninspected logs, when there was any since its last line, the packets
// the kernel dropped because the program did not keep up, the TCP streams that
// were opened before it watched, and the streams that gave way to newer ones
// because the address that opened them has more than the tables hold.
func reportUninspected(ctx context.Context, en engine.Engine, packetIO io.PacketIO) {
	drops, _ := packetIO.(io.DropCounter)
	report := uninspectedReport{en: en, drops: drops}
	ticker := time.NewTicker(uninspectedCheck)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if fields := report.look(now); fields != nil {
				logger.Warn("traffic not inspected", fields...)
			}
		}
	}
}

type uninspectedReport struct {
	en    engine.Engine
	drops io.DropCounter // nil when the packet IO does not count

	queue, socket, unseen, pushed uint64 // as the last line left them
	last                          time.Time
}

// look returns the fields of a line that is due, nil when nothing was missed
// since the last line or that line is less than uninspectedInterval old. The
// packets dropped come with the address that sent the most packets in the same
// time: the kernel drops whatever arrives while the queue is full, so the
// dropped packets themselves name nobody.
func (r *uninspectedReport) look(now time.Time) []zap.Field {
	queue, socket := r.queue, r.socket
	if r.drops != nil {
		var err error
		socket, queue, err = r.drops.Dropped()
		if err != nil {
			logger.Debug("packets that found the queue full are not counted", zap.Error(err))
			queue = r.queue
		}
	}
	unseen := r.en.UnseenStarts()
	pushed, from := r.en.PushedOut()
	if pushed == r.pushed {
		from = ""
	}
	if queue == r.queue && socket == r.socket && unseen == r.unseen && pushed == r.pushed {
		r.en.Busiest() // nothing was missed: count the senders anew
		return nil
	}
	if !r.last.IsZero() && now.Sub(r.last) < uninspectedInterval {
		return nil
	}
	busiest, packets, total := r.en.Busiest()
	fields := []zap.Field{
		zap.Uint64("droppedQueueFull", queue-r.queue),
		zap.Uint64("droppedSocketFull", socket-r.socket),
		zap.Uint64("streamsAlreadyOpen", unseen-r.unseen),
		zap.Uint64("streamsPushedOut", pushed-r.pushed),
		zap.String("pushedOutBy", from),
		zap.String("busiest", busiest),
		zap.Uint64("busiestPackets", packets),
		zap.Uint64("packets", total),
	}
	r.queue, r.socket, r.unseen, r.pushed, r.last = queue, socket, unseen, pushed, now
	return fields
}

type engineLogger struct{}

func (l *engineLogger) WorkerStart(id int) {
	logger.Debug("worker started", zap.Int("id", id))
}

func (l *engineLogger) WorkerStop(id int) {
	logger.Debug("worker stopped", zap.Int("id", id))
}

func (l *engineLogger) TCPStreamNew(workerID int, info ruleset.StreamInfo) {
	logger.Debug("new TCP stream",
		zap.Int("workerID", workerID),
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()))
}

func (l *engineLogger) TCPStreamPropUpdate(info ruleset.StreamInfo, close bool) {
	logger.Debug("TCP stream property update",
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()),
		zap.Any("props", info.Props),
		zap.Bool("close", close))
}

func (l *engineLogger) TCPStreamAction(info ruleset.StreamInfo, action ruleset.Action, noMatch bool) {
	logger.Info("TCP stream action",
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()),
		zap.String("action", action.String()),
		zap.Bool("noMatch", noMatch))
}

func (l *engineLogger) UDPStreamNew(workerID int, info ruleset.StreamInfo) {
	logger.Debug("new UDP stream",
		zap.Int("workerID", workerID),
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()))
}

func (l *engineLogger) UDPStreamPropUpdate(info ruleset.StreamInfo, close bool) {
	logger.Debug("UDP stream property update",
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()),
		zap.Any("props", info.Props),
		zap.Bool("close", close))
}

func (l *engineLogger) UDPStreamAction(info ruleset.StreamInfo, action ruleset.Action, noMatch bool) {
	logger.Info("UDP stream action",
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()),
		zap.String("action", action.String()),
		zap.Bool("noMatch", noMatch))
}

// RuleMatch writes the one line a rule's match on a stream gets. It holds what a
// program reading the log needs to tell who did what: the rule, what was done
// about it, the stream's protocol and both ends, and what the rule matched on,
// the properties of the analyzers its expression names.
func (l *engineLogger) RuleMatch(info ruleset.StreamInfo, match ruleset.RuleMatch, action, held ruleset.Action) {
	fields := []zap.Field{
		zap.String("rule", match.Rule),
		zap.String("action", matchActionString(action)),
	}
	if held != ruleset.ActionMaybe {
		// Monitor mode kept the rule from doing this
		fields = append(fields, zap.String("wouldAction", held.String()))
	}
	fields = append(fields,
		zap.String("proto", info.Protocol.String()),
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()),
		zap.Any("props", match.Props))
	logger.Info(ruleMatchMsg, fields...)
}

// ruleMatchMsg is the message of a rule match's log line.
const ruleMatchMsg = "rule match"

// matchActionString names what a rule's match did: "log" when it did nothing else.
func matchActionString(a ruleset.Action) string {
	if a == ruleset.ActionMaybe {
		return "log"
	}
	return a.String()
}

func (l *engineLogger) ModifyError(info ruleset.StreamInfo, err error) {
	logger.Error("modify error",
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()),
		zap.Error(err))
}

func (l *engineLogger) AnalyzerDebugf(streamID int64, name string, format string, args ...any) {
	logger.Debug("analyzer debug message",
		zap.Int64("id", streamID),
		zap.String("name", name),
		zap.String("msg", fmt.Sprintf(format, args...)))
}

func (l *engineLogger) AnalyzerInfof(streamID int64, name string, format string, args ...any) {
	logger.Info("analyzer info message",
		zap.Int64("id", streamID),
		zap.String("name", name),
		zap.String("msg", fmt.Sprintf(format, args...)))
}

func (l *engineLogger) AnalyzerErrorf(streamID int64, name string, format string, args ...any) {
	logger.Error("analyzer error message",
		zap.Int64("id", streamID),
		zap.String("name", name),
		zap.String("msg", fmt.Sprintf(format, args...)))
}

type rulesetLogger struct{}

func (l *rulesetLogger) MatchError(info ruleset.StreamInfo, name string, err error) {
	logger.Error("ruleset match error",
		zap.String("name", name),
		zap.Int64("id", info.ID),
		zap.String("src", info.SrcString()),
		zap.String("dst", info.DstString()),
		zap.Error(err))
}

func envOrDefaultString(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
