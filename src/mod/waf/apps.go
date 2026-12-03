package waf

import "embed"

//go:embed crsplugins/*/*.conf
var pluginFS embed.FS

// App is a CRS application exclusion package.
type App struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

var apps = []App{
	{"cpanel", "cPanel"},
	{"dokuwiki", "DokuWiki"},
	{"drupal", "Drupal"},
	{"nextcloud", "Nextcloud"},
	{"phpbb", "phpBB"},
	{"phpmyadmin", "phpMyAdmin"},
	{"wordpress", "WordPress"},
	{"xenforo", "XenForo"},
}

func Apps() []App { return apps }

func isApp(id string) bool {
	for _, a := range apps {
		if a.ID == id {
			return true
		}
	}
	return false
}
