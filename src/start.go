package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/auth/sso/oauth2"

	"github.com/rtadams89/waymark-proxy/mod/access"
	"github.com/rtadams89/waymark-proxy/mod/acme"
	"github.com/rtadams89/waymark-proxy/mod/auth"
	"github.com/rtadams89/waymark-proxy/mod/auth/sso/forward"
	"github.com/rtadams89/waymark-proxy/mod/auth/sso/zorxauth"
	"github.com/rtadams89/waymark-proxy/mod/database"
	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy/dpcore"
	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy/loadbalance"
	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy/redirection"
	"github.com/rtadams89/waymark-proxy/mod/geodb"
	"github.com/rtadams89/waymark-proxy/mod/info/logger"
	"github.com/rtadams89/waymark-proxy/mod/info/logviewer"
	"github.com/rtadams89/waymark-proxy/mod/info/usageinfo"
	"github.com/rtadams89/waymark-proxy/mod/l4proxy"
	"github.com/rtadams89/waymark-proxy/mod/mdns"
	"github.com/rtadams89/waymark-proxy/mod/netstat"
	"github.com/rtadams89/waymark-proxy/mod/pathrule"
	"github.com/rtadams89/waymark-proxy/mod/statistic"
	"github.com/rtadams89/waymark-proxy/mod/statistic/analytic"
	"github.com/rtadams89/waymark-proxy/mod/tlscert"
	"github.com/rtadams89/waymark-proxy/mod/webserv"
)

// startupSequence starts all required modules in order

func startupSequence() {
	l, err := logger.NewLogger(LOG_PREFIX, *path_logFile)
	if err == nil {
		SystemWideLogger = l
	} else {
		panic(err)
	}

	if !*enableLog {
		//Disable file logging, use fmt logger instead
		l, err = logger.NewFmtLogger()
		if err != nil {
			panic(err)
		}
		SystemWideLogger = l
	}

	// Log file and syslog outputs, applied before anything is logged
	initLogOutputs()

	if !*enableLog {
		SystemWideLogger.Println("System wide logging is disabled, all logs will be printed to STDOUT only")
	} else {
		// Load log configuration from file
		logConfig, err := logger.LoadLogConfig(CONF_LOG_CONFIG)
		if err != nil {
			SystemWideLogger.Println("Failed to load log config, using defaults: " + err.Error())
			logConfig = &logger.LogConfig{
				Enabled:  false,
				MaxSize:  "0",
				Compress: true,
			}
		}

		// Apply the configuration
		if err := l.ApplyLogConfig(logConfig); err != nil {
			SystemWideLogger.Println("Failed to apply log config: " + err.Error())
		}

		SystemWideLogger = l
		if !logConfig.Enabled {
			SystemWideLogger.Println("Log rotation is disabled")
		} else {
			SystemWideLogger.Println("Log rotation is enabled, max log file size " + logConfig.MaxSize)
		}
		SystemWideLogger.Println("System wide logging is enabled")
	}

	LogViewer = logviewer.NewLogViewer(&logviewer.ViewerOption{
		RootFolder: *path_logFile,
	})

	//Create database
	backendType := selectedDBBackend()
	l.PrintAndLog("database", "Using "+backendType.String()+" as the database backend", nil)
	db, err := database.NewDatabase(*path_database, backendType)
	if err != nil {
		log.Fatal(err)
	}
	sysdb = db
	useConfFileTables()  // settings kept as files in the config folder
	haApplyPendingSync() // apply configuration copied from the HA active node
	sysdb.NewTable("settings")

	os.MkdirAll(TMP_FOLDER, 0775)
	os.MkdirAll(CONF_HTTP_PROXY, 0775)
	restrictProxyConfigFiles()

	//Create an auth agent
	sessionKey, err := auth.GetSessionKey(sysdb, SystemWideLogger)
	if err != nil {
		log.Fatal(err)
	}
	authAgent = auth.NewAuthenticationAgent(SYSTEM_NAME, []byte(sessionKey), sysdb, true, SystemWideLogger, func(w http.ResponseWriter, r *http.Request) {
		//Not logged in. Redirecting to login page
		http.Redirect(w, r, "/login.html", http.StatusTemporaryRedirect)
	})
	initAdminSetupCode()

	initCertKeyType()

	//Create a TLS certificate manager
	tlsCertManager, err = tlscert.NewManager(CONF_CERT_STORE, SystemWideLogger)
	if err != nil {
		panic(err)
	}
	tlsCertManager.UsedBy = certUsage

	//Create a redirection rule table
	db.NewTable("redirect")
	redirectAllowRegexp := false
	db.Read("redirect", "regex", &redirectAllowRegexp)
	redirectCaseSensitive := false
	db.Read("redirect", "case_sensitive", &redirectCaseSensitive)
	redirectTable, err = redirection.NewRuleTable(CONF_REDIRECTION, redirectAllowRegexp, redirectCaseSensitive, SystemWideLogger)
	if err != nil {
		panic(err)
	}

	geodbStore, err = geodb.NewGeoDb(sysdb, &geodb.StoreOptions{
		AllowSlowIpv4LookUp:          !*enableHighSpeedGeoIPLookup,
		AllowSlowIpv6Lookup:          !*enableHighSpeedGeoIPLookup,
		Logger:                       SystemWideLogger,
		SlowLookupCacheClearInterval: GEODB_CACHE_CLEAR_INTERVAL * time.Minute,
		ExternalGeoDBFolder:          CONF_GEODB_PATH,
		Disabled:                     !geoIPEnabledSetting(), // GeoIP lookups can be turned off
	})
	if err != nil {
		panic(err)
	}

	loadBalancer = loadbalance.NewLoadBalancer(&loadbalance.Options{
		SessionKey: stickySessionKey(), // sticky session cookie key
		Geodb:      geodbStore,
		Logger:     SystemWideLogger,
	})

	accessController, err = access.NewAccessController(&access.Options{
		Logger:             *SystemWideLogger,
		Database:           sysdb,
		GeoDB:              geodbStore,
		ConfigFolder:       CONF_ACL,         // ACLs and objects (conf/acl)
		LegacyFolder:       CONF_ACCESS_RULE, // legacy access rules, converted once
		TrustedProxiesFile: CONF_TRUSTED_PROXIES,
	})
	if err != nil {
		panic(err)
	}
	migrateTrustedProxyDescriptions(accessController, sysdb)

	//Create authentication providers
	forwardAuthRouter = forward.NewAuthRouter(&forward.AuthRouterOptions{
		Address:  "",
		Logger:   SystemWideLogger,
		Database: sysdb,
	})

	oauth2Router = oauth2.NewOAuth2Router(&oauth2.OAuth2RouterOptions{
		Logger:   SystemWideLogger,
		Database: sysdb,
	})

	zorxAuthRouter = zorxauth.NewAuthRouter(sysdb, SystemWideLogger)
	zorxAuthRouter.IsServedHost = func(host string) bool {
		return dynamicProxyRouter != nil && dynamicProxyRouter.GetProxyEndpointFromHostname(host) != nil
	}

	statisticCollector, err = statistic.NewStatisticCollector(statistic.CollectorOption{
		Database:             sysdb,
		MaxEntriesPerStatMap: *statsMaxEntriesPerMap,
	})
	if err != nil {
		panic(err)
	}
	statisticCollector.SetAutoSave(STATISTIC_AUTO_SAVE_INTERVAL)

	staticWebServer = webserv.NewWebServer(&webserv.WebServerOptions{
		Sysdb:                  sysdb,
		Port:                   strconv.Itoa(WEBSERV_DEFAULT_PORT), //Default Port
		WebRoot:                *path_webserver,
		EnableDirectoryListing: true,
		EnableWebDAV:           false,  //WebDAV disabled by default, can be enabled via UI
		WebDAVPort:             "5488", //Default WebDAV port
		Logger:                 SystemWideLogger,
		AuthAgent:              authAgent,
	})
	staticWebServer.RestorePreviousState()

	netstatBuffers, err = netstat.NewNetStatBuffer(300, SystemWideLogger)
	if err != nil {
		SystemWideLogger.PrintAndLog("netstat", "Failed to load network statistic info", err)
		panic(err)
	}

	// CPU / RAM usage is sampled once per second in the background
	usageinfo.StartBackgroundMonitor()
	initDashboardBandwidthTracker()

	// Path rules

	pathRuleHandler = pathrule.NewPathRuleHandler(&pathrule.Options{
		Enabled:      false,
		ConfigFolder: CONF_PATH_RULE,
	})

	// mDNS discovery of nearby services

	if *allowMdnsScanning {
		portInt, err := strconv.Atoi(strings.Split(*webUIPort, ":")[1])
		if err != nil {
			portInt = 8000
		}

		hostName := *mdnsName
		if hostName == "" {
			hostName = MDNS_HOSTNAME_PREFIX + nodeUUID
		} else {
			hostName = strings.TrimSuffix(hostName, ".local")
		}

		mdnsScanner, err = mdns.NewMDNS(mdns.NetworkHost{
			HostName:     hostName,
			Port:         portInt,
			Domain:       MDNS_IDENTIFY_DOMAIN,
			Model:        MDNS_IDENTIFY_DEVICE_TYPE,
			UUID:         nodeUUID,
			Vendor:       MDNS_IDENTIFY_VENDOR,
			BuildVersion: SYSTEM_VERSION,
		}, "")
		if err != nil {
			SystemWideLogger.Println("Unable to startup mDNS service. Disabling mDNS services")
		} else {
			//Start initial scanning
			go func() {
				hosts := mdnsScanner.Scan(MDNS_SCAN_TIMEOUT, "")
				previousmdnsScanResults = hosts
				SystemWideLogger.Println("mDNS Startup scan completed")
			}()

			//Create a ticker to update mDNS results every 5 minutes
			ticker := time.NewTicker(MDNS_SCAN_UPDATE_INTERVAL * time.Minute)
			stopChan := make(chan bool)
			go func() {
				for {
					select {
					case <-stopChan:
						ticker.Stop()
					case <-ticker.C:
						hosts := mdnsScanner.Scan(MDNS_SCAN_TIMEOUT, "")
						previousmdnsScanResults = hosts
						SystemWideLogger.Println("mDNS scan result updated")
					}
				}
			}()
			mdnsTickerStop = stopChan
		}
	}

	//Create the Layer 4 (TCP / UDP) Proxy Manager
	l4ProxyManager, err = l4proxy.NewL4Proxy(&l4proxy.Options{
		AccessController: accessController,
		ConfigStore:      CONF_L4_PROXY,
		Logger:           SystemWideLogger,
		ObserveConnect:   observeL4Connect,           // passive health monitoring
		OnChange:         UpdateUptimeMonitorTargets, // health checks follow Layer 4 rule changes
	})
	if err != nil {
		panic(err)
	}

	AnalyticLoader = analytic.NewDataLoader(sysdb, statisticCollector)

	/*
		ACME API

		Obtaining certificates from ACME Server
	*/
	//Create a table just to store acme related preferences
	sysdb.NewTable("acmepref")
	acme.SetCertStore(CONF_CERT_STORE)
	dpcore.SetErrorLog(func(m string) { SystemWideLogger.PrintAndLog("http-proxy", m, nil) })
	acmeHandler = initACME()
	acme.SetRenewalStatusFile(filepath.Join(CONF_FOLDER, "acme_renewals.json"))
	acme.CertificatesRenewed = func() { tlsCertManager.UpdateLoadedCertList() }
	acmeAutoRenewer, err = acme.NewAutoRenewer(
		ACME_AUTORENEW_CONFIG_PATH,
		CONF_CERT_STORE,
		int64(*acmeAutoRenewInterval),
		*acmeCertAutoRenewDays,
		acmeHandler,
		SystemWideLogger,
	)
	if err != nil {
		log.Fatal(err)
	}
}

/* Finalize Startup Sequence */
// This sequence start after everything is initialized
func finalSequence() {
	//Start ACME renew agent
	acmeRegisterSpecialRoutingRule()

	registerBuildInRoutingRules()

	//Set the host specific TLS behavior resolver for resolving TLS behavior for each hostname
	tlsCertManager.SetHostSpecificTlsBehavior(dynamicProxyRouter.ResolveHostSpecificTlsBehaviorForHostname)
}

/* Shutdown Sequence */
func ShutdownSeq() {
	SystemWideLogger.Println("Shutting down " + SYSTEM_NAME)
	SystemWideLogger.Println("Closing Netstats Listener")
	if netstatBuffers != nil {
		netstatBuffers.Close()
	}

	SystemWideLogger.Println("Closing Statistic Collector")
	if statisticCollector != nil {
		statisticCollector.Close()
	}

	SystemWideLogger.Println("Saving dashboard bandwidth counters")
	if dashboardBandwidth != nil {
		dashboardBandwidth.Close()
	}
	saveAssetCacheDaily() // keep today's cache stats across restarts
	stopTrafficCapture()  // finish a running capture's file
	if wafEngine != nil {
		wafEngine.Close()
	}

	if mdnsTickerStop != nil {
		SystemWideLogger.Println("Stopping mDNS Discoverer (might take a few minutes)")
		mdnsTickerStop <- true
	}
	if mdnsScanner != nil {
		mdnsScanner.Close()
	}

	SystemWideLogger.Println("Shutting down load balancer")
	if loadBalancer != nil {
		loadBalancer.Close()
	}

	SystemWideLogger.Println("Closing Certificates Auto Renewer")
	if acmeAutoRenewer != nil {
		acmeAutoRenewer.Close()
	}

	if accessController != nil {
		SystemWideLogger.Println("Closing Access Controller")
		accessController.Close()
	}

	if geodbStore != nil {
		SystemWideLogger.Println("Closing Geo-IP Database")
		geodbStore.Close()
	}

	//Close the zorxauth router to save browser sessions
	if zorxAuthRouter != nil {
		SystemWideLogger.Println("Shutting down Waymark Auth Router")
		zorxAuthRouter.Close()
	}

	SystemWideLogger.Println("Cleaning up tmp files")
	os.RemoveAll(TMP_FOLDER)

	SystemWideLogger.Println("Stopping system database")
	sysdb.Close()

	SystemWideLogger.Println("Closing system wide logger")
	SystemWideLogger.Close()
}
