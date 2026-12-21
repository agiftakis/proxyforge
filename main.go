package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// Wails uses Go's `embed` package to embed the frontend files into the binary.
// Any files in the frontend/dist folder will be embedded into the binary and
// made available to the frontend.
// See https://pkg.go.dev/embed for more information.

//go:embed all:frontend/dist
var assets embed.FS

func init() {
	// Registering the event gives the generated frontend bindings its data type.
	application.RegisterEvent[TrafficSummary](eventTrafficNew)
	application.RegisterEvent[InterceptChanged](eventInterceptChanged)
}

// main opens the traffic database, creates the application and its window, starts the
// proxy in the background, and runs until the application exits.
func main() {
	// The proxy is still useful without storage, so carry on if it is unavailable.
	store, dbPath, err := openStore()
	if err != nil {
		log.Printf("traffic will not be saved: %v", err)
	} else {
		log.Printf("traffic database: %s", dbPath)
	}

	// Forwards the proxy's requests to websites. Certificate checks start on at
	// every launch; the setting is never saved.
	up := newUpstream(goproxyTransport())

	// Pauses requests while Intercept is on. It starts off at every launch, and
	// nothing about it is saved.
	icpt := newInterceptService()

	// The passive scanner: rules over saved traffic, findings in the same
	// database. It only ever reads; it sends nothing.
	scanner := &ScannerService{store: store}

	// Create a new Wails application by providing the necessary options.
	// Variables 'Name' and 'Description' are for application metadata.
	// 'Assets' configures the asset server with the 'FS' variable pointing to the frontend files.
	// 'Bind' is a list of Go struct instances. The frontend has access to the methods of these instances.
	// 'Mac' options tailor the application when running an macOS.
	app := application.New(application.Options{
		Name:        "ProxyForge",
		Description: "An intercepting HTTP and HTTPS proxy",
		Services: []application.Service{
			application.NewService(&TrafficService{store: store}),
			application.NewService(&RepeaterService{store: store}),
			application.NewService(&ProxyService{upstream: up}),
			// After ProxyService: Wails shuts services down in reverse order, so
			// Intercept releases its paused requests first.
			application.NewService(icpt),
			application.NewService(scanner),
			// Last, so it shuts down first: Intruder stops its attacks before
			// anything else is torn down. It sends through its own
			// RepeaterService and inherits the sidebar's certificate setting.
			application.NewService(newIntruderService(up)),
			// After Intruder, so it shuts down before it: the active
			// scanner stops any live scan first, so no engine process
			// outlives the app. Its findings go to the same store the
			// passive scanner uses.
			application.NewService(newActiveScanService(store)),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:     "ProxyForge",
		Width:     1280,
		Height:    800,
		MinWidth:  1040,
		MinHeight: 560,
		Windows: application.WindowsWindow{
			Theme: application.Dark, // dark title bar to match the UI
		},
		// Matches --color-canvas in the frontend theme, to avoid a flash while loading.
		BackgroundColour: application.NewRGB(7, 9, 12),
		URL:              "/",
	})

	// Intercept's queue changes are pushed to the frontend. Set before the proxy
	// starts, so no change is missed.
	icpt.setNotify(func(c InterceptChanged) {
		app.Event.Emit(eventInterceptChanged, c)
	})

	// Run the intercepting proxy in the background for the lifetime of the app.
	// Each saved row is pushed to the frontend as it is inserted, and handed to
	// the passive scanner, which works in the background off the proxy path.
	go StartProxy(store, up, icpt, func(e *exchange) {
		app.Event.Emit(eventTrafficNew, summarize(e))
		scanner.ScanLive(e)
	})

	// Run the application. This blocks until the application has been exited.
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
