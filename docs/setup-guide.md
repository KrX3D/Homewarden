# Setup guide

Step by step from a fresh container to a working Homewarden. Each integration also has
its own guide in the app (Integrations, Set up, "Setup guide").

## 1. First start

1. Start the container (see the README). Open `http://<server>:8080`.
2. The setup page asks for a one-time setup token. It is printed in the container log
   (Unraid: Docker tab, click the Homewarden icon, Logs).
3. Create the admin account. The user name is up to you.
4. Behind a reverse proxy (nginx, Nginx Proxy Manager, ...): open Homewarden through it and
   go to Settings, Network, Reverse proxy. It shows the proxy's address; click Trust.

## 2. Devices and integrations

1. Integrations: install what you have (Linux, Docker, Unraid, Proxmox, ...). Set up each
   integration once (shared login and settings); a device only sets what differs.
2. Devices: add devices by hand, or run Scan / let discovery fill the inbox, then Add.
3. Pick the integration per device ("Add as ..."), test the connection, scan.

## 3. Notifications

Settings, Notifications: add a channel (ntfy, Telegram, Discord, Gotify, email,
webhook) and choose which events it gets.

## 4. Off-NAS watcher

Homewarden runs on the NAS. If the container, Docker or the whole NAS goes down,
Homewarden cannot tell you. Two checks run outside of it; both are configuration only.

### Heartbeat (an outside service)

1. Create a check at healthchecks.io, or a Push monitor in Uptime Kuma (running
   somewhere other than the NAS), and copy its URL.
2. Settings, Notifications, card "Watching Homewarden", Heartbeat: paste the URL,
   choose the interval (default 5 minutes), save, "Call now" to test.
3. The outside service alerts you when the calls stop.

### Agent on a Pi watches Homewarden

A Homewarden agent on another always-on device (for example a Raspberry Pi) sends the
alert itself when it cannot reach Homewarden. It does not need Homewarden for that.

1. Add the Pi as a device (Linux integration). On its page, Connection card, Agent:
   install the agent, either with "Install over SSH" or "Show install command" and run it
   on the Pi once. Wait until it shows Connected.
2. Settings, Notifications, card "Watching Homewarden", "Agents watch Homewarden"
   (setting `watch.agents`):
   - tick the Pi's agent (several agents are possible),
   - **Alert through**: a notification channel that does not run on the NAS (ntfy.sh,
     Telegram, Discord, Gotify elsewhere; email is not supported here),
   - **Alert after**: minutes without contact before the alert (default 5),
   - **Also test** (optional): `host:port` of the NAS itself, e.g. `192.168.90.114:445`.
     The alert then says whether only Homewarden or the whole server is down.
3. Save. The agent receives the channel settings with its next poll and stores them in
   its own config file, so it can still send when Homewarden is gone.
4. Test: stop the Homewarden container for longer than "Alert after". The agent sends one
   alert, and one "reachable again" when Homewarden is back.

Notes:

- The agent must be from this Homewarden version or newer; reinstall older agents.
- The channel's token is copied to the agent's config file on the Pi (readable by root
  only). Use a channel you are fine to store there.
- Use both checks if you can: the heartbeat also catches the case where the Pi is down.
