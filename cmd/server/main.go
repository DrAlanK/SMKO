// ============================================================
// 📁 File: cmd/server/main.go
// ============================================================
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"smko-go/internal/config"
	"smko-go/internal/logger"
	"smko-go/internal/router"
	"smko-go/internal/runtimepath"
	"smko-go/internal/security"
	UDPServer "smko-go/internal/udpserver"
	"smko-go/internal/version"
)

func waitForExitInput() {
	stat, _ := os.Stdin.Stat()
	if (stat.Mode() & os.ModeCharDevice) == 0 {
		return
	}
	_, _ = fmt.Fprint(os.Stderr, "Press Enter to exit...")
	reader := bufio.NewReader(os.Stdin)
	_, _ = reader.ReadString('\n')
}

func main() {
	configPath := flag.String("config", "server_config.toml", "Path to server configuration file")
	flag.StringVar(configPath, "c", "server_config.toml", "Alias for -config")
	jsonPath := flag.String("json", "", "Path to server JSON configuration file")
	jsonPathShort := flag.String("j", "", "Alias for -json")
	jsonBase64 := flag.String("json_base64", "", "Load server JSON configuration from base64")
	jsonBase64Alias := flag.String("json-base64", "", "Alias for -json_base64")
	logPath := flag.String("log", "", "Path to log file (optional)")
	flag.StringVar(logPath, "l", "", "Alias for -log")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	flag.BoolVar(versionFlag, "v", false, "Alias for -version")
	genKeyFlag := flag.Bool("genkey", false, "Generate encryption key and exit")
	nowaitFlag := flag.Bool("nowait", false, "Do not wait for input on exit")

	usersPath := flag.String("users", "", "Optional path to multi-user users.json file")
	manageFlag := flag.Bool("manage", false, "Open interactive user management CLI")

	configFlags, err := config.NewServerConfigFlagBinder(flag.CommandLine)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Server flag setup failed: %v\n", err)
		os.Exit(2)
	}
	flag.Parse()

	// تشخیص اتصال ترمینال تعاملی (جلوگیری از باگ systemd)
	isTerminal := false
	if stat, err := os.Stdin.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) != 0 {
		isTerminal = true
	}

	if *manageFlag || (len(os.Args) == 1 && isTerminal) {
		if !isTerminal {
			fmt.Println("❌ Error: Interactive menu cannot run in background/daemon mode (no TTY attached).")
			os.Exit(1)
		}
		router.RunInteractiveManager(*usersPath)
		return
	}

	if *versionFlag {
		fmt.Printf("smko Server Version: %s\n", version.GetVersion())
		return
	}

	effectiveJSONPath := *jsonPath
	if effectiveJSONPath == "" {
		effectiveJSONPath = *jsonPathShort
	}
	effectiveJSONBase64 := *jsonBase64
	if effectiveJSONBase64 == "" {
		effectiveJSONBase64 = *jsonBase64Alias
	}
	if effectiveJSONPath != "" && effectiveJSONBase64 != "" {
		_, _ = fmt.Fprintln(os.Stderr, "Server startup failed: only one of -json and -json_base64 can be used")
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	resolvedConfigPath := runtimepath.Resolve(*configPath)
	overrides := configFlags.Overrides()

	var cfg config.ServerConfig
	switch {
	case effectiveJSONBase64 != "":
		cfg, err = config.LoadServerConfigFromJSONBase64WithOverrides(effectiveJSONBase64, overrides)
		resolvedConfigPath = cfg.ConfigPath
	case effectiveJSONPath != "":
		resolvedConfigPath = runtimepath.Resolve(effectiveJSONPath)
		cfg, err = config.LoadServerConfigWithOverrides(resolvedConfigPath, overrides)
	default:
		cfg, err = config.LoadServerConfigWithOverrides(resolvedConfigPath, overrides)
	}
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Server startup failed: %v\n", err)
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	var log *logger.Logger
	if *logPath != "" {
		log = logger.NewWithFile("smko Server", cfg.LogLevel, *logPath)
	} else {
		log = logger.New("smko Server", cfg.LogLevel)
	}

	log.Infof("============================================================")
	log.Infof("<cyan>GitHub:</cyan> <yellow>https://github.com/DrAlanK/SMKO</yellow>")
	log.Infof("<cyan>Telegram:</cyan> <yellow>@smko</yellow>")
	log.Infof("<cyan>Build Version:</cyan> <yellow>%s</yellow>", version.GetVersion())
	log.Infof("============================================================")

	log.Infof("\U0001F680 <magenta>smko Server starting ...</magenta>")

	keyInfo, err := security.EnsureServerEncryptionKey(cfg)
	if err != nil {
		log.Errorf("\u274C <red>Encryption Key Setup Failed</red> <magenta>|</magenta> <cyan>%v</cyan>", err)
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}
	if *genKeyFlag {
		if keyInfo.Generated {
			log.Infof(
				"\U0001F5DD\uFE0F <green>Encryption Key Generated, Path: <cyan>%s</cyan></green>",
				keyInfo.Path,
			)
		} else {
			log.Infof(
				"\U0001F5C2 <yellow>Encryption Key Already Exists, Path: <cyan>%s</cyan></yellow>",
				keyInfo.Path,
			)
		}
		return
	}

	codec, err := security.NewCodecFromConfig(cfg, keyInfo.Key)
	if err != nil {
		log.Errorf("\u274C <red>Encryption Codec Setup Failed</red> <magenta>|</magenta> <cyan>%v</cyan>", err)
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	universalCodec, err := security.NewUniversalAEADCodec(cfg.DataEncryptionMethod, keyInfo.Key, cfg.UniversalAEADMethods)
	if err != nil {
		log.Errorf("\u274C <red>Universal AEAD Codec Setup Failed</red> <magenta>|</magenta> <cyan>%v</cyan>", err)
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	srv := UDPServer.New(cfg, log, codec, *usersPath)
	srv.SetUniversalCodec(universalCodec)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Infof("\U0001F680 <green>Server Configuration Loaded</green>")
	
	if len(cfg.Domain) > 0 {
		log.Infof(
			"\U0001F310 <green>Allowed Domains: <cyan>%s</cyan>, Min Label:<cyan>%d</cyan></green>",
			strings.Join(cfg.Domain, ", "),
			cfg.MinVPNLabelLength,
		)
	} else {
		log.Errorf("⚠️ <red>No Allowed Domains Configured! Add DOMAIN entries to server_config.toml.</red>")
		if !*nowaitFlag {
			waitForExitInput()
		}
		os.Exit(1)
	}

	log.Infof(
		"\U0001F510 <green>Encryption Method: <cyan>%s</cyan> <gray>(id=%d)</gray></green>",
		keyInfo.MethodName,
		keyInfo.MethodID,
	)
	if cfg.UseExternalSOCKS5 {
		authMode := "OFF"
		if cfg.SOCKS5Auth {
			authMode = "ON"
		}
		log.Infof(
			"\U0001F9E6 <green>External SOCKS5 Upstream: <cyan>%s:%d</cyan> <magenta>|</magenta> Auth: <cyan>%s</cyan></green>",
			cfg.ForwardIP,
			cfg.ForwardPort,
			authMode,
		)
	}

	if keyInfo.Generated {
		log.Warnf(
			"\U0001F5DD\uFE0F <yellow>Encryption Key Generated, Path: <cyan>%s</cyan></yellow>",
			keyInfo.Path,
		)
	} else {
		log.Infof(
			"\U0001F5C2 <green>Encryption Key Loaded, Path: <cyan>%s</cyan></green>",
			keyInfo.Path,
		)
	}

	if universalCodec.Enabled() {
		log.Infof(
			"\U0001F6E1\uFE0F <green>Universal AEAD Auto-Detect: <cyan>ENABLED</cyan> (methods=<cyan>%v</cyan>, primary=<cyan>%d</cyan>)</green>",
			universalCodec.EnabledMethods(),
			cfg.DataEncryptionMethod,
		)
	} else {
		log.Infof(
			"\U0001F6E1\uFE0F <green>Universal AEAD Auto-Detect: <yellow>DISABLED</yellow> (locked to method=<cyan>%d</cyan>)</green>",
			cfg.DataEncryptionMethod,
		)
	}
	keyPreview := keyInfo.Key
	if len(keyPreview) > 8 {
		keyPreview = keyPreview[:4] + "***" + keyPreview[len(keyPreview)-4:]
	}
	log.Infof("\U0001F511 <green>Active Encryption Key: <yellow>%s</yellow> (len=%d)</green>", keyPreview, len(keyInfo.Key))
	log.Debugf("\u25B6\uFE0F <green>Starting UDP Server...</green>")

	if err := srv.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Errorf("\U0001F4A5 <red>Server Stopped Unexpectedly, <cyan>%v</cyan></red>", err)
		os.Exit(1)
	}

	log.Infof("\U0001F6D1 <yellow>Server Stopped</yellow>")
}