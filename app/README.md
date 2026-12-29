# PurrWall LuCI UI

React 19 + TypeScript + Vite frontend for the PurrWall OpenWrt package.

- Source code: `src/pages/` (Overview, Proxies, Routing, DNS, Clients, Diagnostics, Settings) and `src/components/`.
- Styling: `src/App.css` — includes the `#purrwall-luci-host` isolation block at the end that protects the layout from LuCI Bootstrap global rules. Keep that block last and do not change its selector prefix.
- Production bundle: built by Vite and packaged by `../openwrt/build-bundle.sh` into the LuCI `view/purrwall` directory.

Commands (run from this directory with Node.js installed):

```bash
npm run lint
npx tsc -b
npm run build
```
