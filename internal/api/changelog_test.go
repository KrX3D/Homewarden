package api

import "testing"

func TestGitHubReleasesAPI(t *testing.T) {
	for link, want := range map[string]string{
		"https://github.com/AdguardTeam/AdGuardHome/releases":                "https://api.github.com/repos/AdguardTeam/AdGuardHome/releases?per_page=3",
		"https://github.com/go-gitea/gitea/releases/tag/v1.25.2":             "https://api.github.com/repos/go-gitea/gitea/releases/tags/v1.25.2",
		"https://github.com/NginxProxyManager/nginx-proxy-manager/releases/": "https://api.github.com/repos/NginxProxyManager/nginx-proxy-manager/releases?per_page=3",
		"https://community.ui.com/releases/x/y":                              "",
		"https://github.com/a/b/issues":                                      "",
	} {
		if got := githubReleasesAPI(link); got != want {
			t.Errorf("%s: got %q want %q", link, got, want)
		}
	}
}
