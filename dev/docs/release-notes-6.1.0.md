# Apophis 6.1.0

6.1.0 is 6.0.0 plus the opening screens. Nothing else changes. The no-module baseline is still pinned at 466,343 packets, and every 6.0.0 option is as it was.

## Opening screens

- **Six screens.** The app opens on one of six: a synthetic day, an ouroboros, a pre-flight, a company badge, a tape and a V6 engine. One is chosen at random each time `/` is opened. Start goes to `/app`, which is Compose.
- **Pin one.** `?screen=<name>` shows one screen: `synthetic-day`, `ouroboros`, `preflight`, `company-badge`, `tape` or `engine`. An unknown name gives a random screen.
- **The session cookie.** The one-time `?launch=` code in the printed address is now spent by the opening screen, so the screen's response issues the session cookie. Launchers and test harnesses that open the printed address still get it. Single-user, loopback only: reloading after a browser restart loses the cookie, so reopen the printed address.
- **Adding a screen.** A new `.html` file in `ui/splash/` is picked up with no other change. If the folder cannot be read, the app opens Compose as before.
- **Not checked.** The screens are described from the server code. How each one looks and animates was not reviewed for this note.

## Docs

New Help article: The opening screens. `README-GUI.md` describes the opening screen, the pin and the cookie.
