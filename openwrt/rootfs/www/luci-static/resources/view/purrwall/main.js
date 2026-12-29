'use strict';
'require view';

return view.extend({
	render: function() {
		var session = L.env && L.env.sessionid;
		var host = E('div', { id: 'purrwall-luci-host' });
		var mount = E('div', { id: 'purrwall-root' });
		host.appendChild(mount);

		if (!session) {
			mount.textContent = 'LuCI session is not available. Re-open PurrWall from the authenticated OpenWrt interface.';
			return host;
		}

		var buildRev = '__PW_BUILD_ID__';
		var assetUrl = function (path) {
			var url = L.resource('view/purrwall/assets/' + path);
			return buildRev ? url + (url.indexOf('?') === -1 ? '?v=' : '&v=') + buildRev : url;
		};

		window.PurrwallRuntime = { session: session, endpoint: '/ubus', logoUrl: L.resource('view/purrwall/assets/logo.png') };
		window.__purrwallManualMount = true;

		document.querySelectorAll('link[data-purrwall], script[data-purrwall]').forEach(function(el) {
			el.parentNode && el.parentNode.removeChild(el);
		});

		var css = document.createElement('link');
		css.rel = 'stylesheet';
		css.href = assetUrl('app.css');
		css.setAttribute('data-purrwall', 'styles');
		document.head.appendChild(css);

		var script = document.createElement('script');
		script.type = 'module';
		script.src = assetUrl('app.js');
		script.setAttribute('data-purrwall', 'bundle');
		script.onload = function() {
			if (window.PurrwallMount) window.PurrwallMount(mount);
			else mount.textContent = 'PurrWall bundle loaded without its mount entry point.';
		};
		script.onerror = function() {
			mount.textContent = 'Unable to load the PurrWall static bundle. Check LuCI resource permissions and package integrity.';
		};
		document.head.appendChild(script);
		return host;
	}
});
