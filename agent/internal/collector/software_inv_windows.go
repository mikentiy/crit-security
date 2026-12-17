//go:build windows

package collector

import (
	"sort"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func GetInstalledSoftware() []SoftwareItem {
	seen := map[string]SoftwareItem{}
	paths := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
	roots := []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER}

	for _, root := range roots {
		for _, basePath := range paths {
			k, err := registry.OpenKey(root, basePath, registry.ENUMERATE_SUB_KEYS)
			if err != nil {
				continue
			}
			subkeys, err := k.ReadSubKeyNames(-1)
			k.Close()
			if err != nil {
				continue
			}
			for _, sk := range subkeys {
				sub, err := registry.OpenKey(root, basePath+`\`+sk, registry.QUERY_VALUE)
				if err != nil {
					continue
				}
				name, _, err := sub.GetStringValue("DisplayName")
				ver, _, _ := sub.GetStringValue("DisplayVersion")
				pub, _, _ := sub.GetStringValue("Publisher")
				sub.Close()

				name = strings.TrimSpace(name)
				if err != nil || name == "" {
					continue
				}
				key := strings.ToLower(name)
				if _, ok := seen[key]; !ok {
					seen[key] = SoftwareItem{
						Name:      name,
						Version:   strings.TrimSpace(ver),
						Publisher: strings.TrimSpace(pub),
					}
				}
			}
		}
	}

	var list []SoftwareItem
	for _, v := range seen {
		list = append(list, v)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}
