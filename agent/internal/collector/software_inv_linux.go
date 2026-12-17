//go:build !windows

package collector

import (
	"bufio"
	"bytes"
	"os/exec"
	"strings"
)

func GetInstalledSoftware() []SoftwareItem {
	var list []SoftwareItem
	if out, err := exec.Command("dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n").Output(); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			p := strings.Split(sc.Text(), "\t")
			if len(p) >= 2 {
				pub := ""
				if len(p) >= 3 {
					pub = p[2]
				}
				list = append(list, SoftwareItem{p[0], p[1], pub})
			}
		}
	}
	return list
}
