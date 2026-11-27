import { Container, getContainer } from "@cloudflare/containers";

// Durable-Object-backed container class for the headscale-rs control
// plane. Wrangler binds this class to the container image declared in
// wrangler.jsonc (`containers[].class_name: "HeadscaleContainer"`).
export class HeadscaleContainer extends Container {
	// Port the headscale-rs binary listens on inside the container
	// (config listen_addr 0.0.0.0:8080; see wrangler.jsonc vars).
	defaultPort = 8080;

	// Stop the instance after 30 minutes with no requests. A control
	// plane is latency-sensitive (nodes long-poll /machine/map), so a
	// longer window trades cost for wake-up latency; "30m" is the
	// starting point, not a guarantee of 24/7 uptime. If the tailnet
	// must never cold-start, raise this and/or add a keep-alive cron
	// that hits /health — see README.md.
	sleepAfter = "30m";

	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		// Worker vars/secrets NEVER reach the container unless passed
		// here. Forward the (non-secret) HEADSCALE_* vars from
		// wrangler.jsonc; add secret forwards the same way, e.g.
		//   OIDC_CLIENT_SECRET: env.OIDC_CLIENT_SECRET,
		// after setting the secret with `cf-wrangler secret put`.
		// The container entrypoint consumes these when it renders
		// /var/lib/headscale/config.yaml (see DOCKERFILE-NOTES.md).
		this.envVars = {
			HEADSCALE_CONFIG: env.HEADSCALE_CONFIG,
			HEADSCALE_LISTEN_ADDR: env.HEADSCALE_LISTEN_ADDR,
			HEADSCALE_SERVER_URL: env.HEADSCALE_SERVER_URL,
		};
	}
}

interface Env {
	HEADSCALE_CONTAINER: DurableObjectNamespace<HeadscaleContainer>;
	HEADSCALE_CONFIG: string;
	HEADSCALE_LISTEN_ADDR: string;
	HEADSCALE_SERVER_URL: string;
	// OIDC_CLIENT_SECRET?: string; // secret — uncomment once set
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		// One fixed instance id ("headscale") for the whole tailnet:
		// the SQLite database is a single-writer local file, so there
		// must never be two live container instances serving different
		// state. This matches max_instances: 1 in wrangler.jsonc.
		const container = getContainer(env.HEADSCALE_CONTAINER, "headscale");
		return container.fetch(request);
	},
};
