package main

import "sort"

type hostProfile struct {
	Host             string `json:"host"`
	FailedLogins     int    `json:"failed_logins"`
	PrivilegeChanges int    `json:"privilege_changes"`
	Alerts           int    `json:"correlated_alerts"`
	Priority         string `json:"review_priority"`
}

func buildProfiles(events []event, alerts []alert) []hostProfile {
	hosts := make(map[string]*hostProfile)
	for _, e := range events {
		p := hosts[e.host]
		if p == nil {
			p = &hostProfile{Host: e.host, Priority: "routine"}
			hosts[e.host] = p
		}
		switch e.kind {
		case "login_failed":
			p.FailedLogins++
		case "privilege_changed":
			p.PrivilegeChanges++
			p.Priority = "review"
		}
	}
	for _, a := range alerts {
		p := hosts[a.Host]
		p.Alerts++
		p.Priority = "high"
	}
	profiles := make([]hostProfile, 0, len(hosts))
	for _, p := range hosts {
		profiles = append(profiles, *p)
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Host < profiles[j].Host })
	return profiles
}
