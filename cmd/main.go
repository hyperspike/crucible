package main

import (
	"crypto/tls"
	"flag"
	"os"
	"strings"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	cruciblev1alpha1 "hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/controller"

	// Providers built into the manager.
	_ "hyperspike.io/crucible/pkg/provider/all"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(cruciblev1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var webhookPort int
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Port the webhook server listens on. "+
		"Defaults to 9443. Set -1 to disable the webhook server.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	opts := zap.Options{
		Development: true,
	}
	var agentCA string
	var renewBefore time.Duration
	flag.DurationVar(&renewBefore, "agent-renew-before", controller.DefaultRenewBefore,
		"On a hub, how long before a workload agent's client certificate expires to renew it.")
	flag.StringVar(&agentCA, "agent-ca-secret", controller.DefaultAgentCA.String(),
		"On a hub, the namespace/name of the argocd-agent CA Secret "+
			"that workload agents' client certificates are issued from.")
	var keyServers string
	flag.StringVar(&keyServers, "key-servers", "",
		"On a bare metal cluster, the namespace/name of a Secret with the site's key servers ("+
			controller.KeyServersKey+") and the cluster's withdraw key ("+controller.WithdrawKeyKey+
			"). With it, retiring a Machine withdraws it from every key server.")
	repair := controller.RepairOptions{Mode: controller.RepairObserve}
	flag.Var(&repair.Mode, "node-repair",
		"On a bare metal cluster, what to do about broken nodes: Off, Observe (only say what it would do), or Automatic.")
	flag.DurationVar(&repair.NotReadyFor, "node-repair-after", controller.DefaultRepairNotReadyFor,
		"How long a node isn't Ready before it's repaired.")
	flag.DurationVar(&repair.Wait, "node-repair-wait", controller.DefaultRepairWait,
		"How long a repair has to make the node Ready before the next step.")
	flag.DurationVar(&repair.Patience, "node-repair-patience", controller.DefaultRepairPatience,
		"How long to repair nothing after the operator or the API server starts.")
	etcdBackup := flag.Bool("etcd-backup", true,
		"Take snapshots of etcd for self-managed Clusters with spec.selfManaged.backup.")
	certificateRenewal := flag.Bool("certificate-renewal", true,
		"Have the control-plane nodes of self-managed Clusters renew kubeadm's certificates, one at a time, "+
			"before they run out.")
	nodeUpgrades := flag.Bool("node-upgrades", true,
		"Roll the release in spec.selfManaged.release of self-managed Clusters out over their nodes.")
	storage := flag.Bool("storage", true,
		"Apply the storage network of self-managed Clusters with spec.selfManaged.storageNetwork, "+
			"and with spec.selfManaged.rook their CephCluster.")
	loadBalancer := flag.Bool("load-balancer", true,
		"Give Services of type LoadBalancer addresses from spec.selfManaged.loadBalancer of self-managed Clusters, "+
			"announced over BGP.")
	networkDevices := flag.Bool("network-devices", true,
		"On a bare metal cluster, keep the DHCP and DNS entries of the cluster's nodes on the site's routers, "+
			"as its NetworkDevices say.")
	nodeOrders := flag.Bool("node-orders-api", true,
		"Hand the orders written on self-managed nodes' Nodes to their agents too, through the agents' API, "+
			"with a certificate from a CertificateSigningRequest. Harmless on a cluster without self-managed nodes.")
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
		Port:    webhookPort,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "12245ecf.hyperspike.io",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	caNamespace, caName, ok := strings.Cut(agentCA, "/")
	if !ok || caNamespace == "" || caName == "" {
		setupLog.Error(nil, "--agent-ca-secret must be namespace/name", "value", agentCA)
		os.Exit(1)
	}
	var keyServersName types.NamespacedName
	if keyServers != "" {
		namespace, name, ok := strings.Cut(keyServers, "/")
		if !ok || namespace == "" || name == "" {
			setupLog.Error(nil, "--key-servers must be namespace/name", "value", keyServers)
			os.Exit(1)
		}
		keyServersName = types.NamespacedName{Namespace: namespace, Name: name}
	}
	setupOpts := controller.Options{
		KeyServers:  keyServersName,
		AgentCA:     types.NamespacedName{Namespace: caNamespace, Name: caName},
		RenewBefore: renewBefore,
		Repair:      repair,
		// Off, it leaves NetworkDevices alone, and Nodes unwatched.
		NetworkDevices: *networkDevices,
		Backup:         *etcdBackup,
		Certificates:   *certificateRenewal,
		Upgrades:       *nodeUpgrades,
		Storage:        *storage,
		LoadBalancer:   *loadBalancer,
		NodeOrders:     *nodeOrders,
	}
	if err := controller.Setup(mgr, setupOpts); err != nil {
		setupLog.Error(err, "Failed to set up controllers")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}
