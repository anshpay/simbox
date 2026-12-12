# Set up Simbox for the user

Use this guide when someone asks you to deploy Simbox or set up its cloud console. Cloud deployment is in early testing. Start with the [deployment guide](https://github.com/anshpay/simbox/blob/main/deploy/README.md) and [hosting restrictions](https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks). If you have a checkout, use the matching local files and templates.

## Choose a deployment

1. Use the user's stated goal, provider, budget and existing resources. Ask only for missing decisions that affect the deployment. If the goal is unclear, ask whether they want to try the console, keep a development environment, or boot a simulator.
2. Check for an existing deployment before creating another. Prefer an authorized Linux amd64 host with Docker when available. For [Railway](https://railway.com/new/template/p0lBDz), use the hosted template with a generated token and persistent volume. Expect console access only until the host checks pass. Render includes a paid disk. DigitalOcean App Platform is suitable only for a temporary console. For other providers, follow the provider instructions in the deployment guide.
3. Before creating billable resources or exposing the service publicly, explain the plan, current compute and storage charges, and who can reach it. Get approval if the user has not already authorized those choices. If the goal requires unavailable hardware, permissions or persistent storage, explain the limitation before spending money.

For a console-only trial on an existing Docker host, use the CPU image with a named volume and loopback binding. Check that the name, volume and port are unused first. The Compose and cloud-init examples request extra mount privileges for Darling. Explain those permissions before using either template.

```bash
docker run -d --name simbox -p 127.0.0.1:8080:8080 \
  -v simbox-data:/data -e SIMBOX_AUTO_TOKEN=1 \
  ghcr.io/anshpay/simbox:latest
```

The user can read the generated token privately in their own terminal with `docker exec simbox cat /data/simbox/deploy-token`. Do not run that command in a shared transcript. Use `http://127.0.0.1:8080` locally or forward the port over SSH.

## Deploy and verify

- Use the repository template for the chosen provider. Keep authentication enabled. Store a unique random `SIMBOX_AUTH_TOKEN` in the provider's secret manager, or use the template's generated token. Tell the user where to retrieve it privately. Never put secrets in chat, logs, source files or reports.
- Prefer a local tunnel or HTTPS. Verify the port and where `/data` is mounted. Confirm the provider retains that volume across redeploys if persistence is needed. Preserve existing data and credentials.
- Start the console first. Leave automatic downloads off. Do not upload Xcode, fetch Apple runtimes, weaken isolation or add privileges to work around a failed check.
- Check `/healthz`, then verify sign-in and inspect **Host Capabilities** or authenticated `/api/status`. If only the user can sign in, ask them to complete that step privately. A healthy gateway proves only that the console service is running. Report the simulator status separately. In `dev-only` mode, explain that local simulator boot is unavailable. Only claim a successful boot if you observed one.
- If setup fails, identify the failed step and give the smallest corrective action. Check for resources still accruing charges. Never delete existing data or create a second paid deployment as a retry without approval.

## When local boot is unavailable

- Offer the [remote worker flow](README.md#remote-worker) for a user-controlled, authorized Linux x86_64 host. Check that the deployed version has **Pair worker** and the worker has `simbox serve worker --help`. Keep one authenticated console replica with persistent storage. Do not provision another machine or change isolation without authorization.
- Verify `simbox serve check` and `simbox native status` on the worker. Explain that console users can see and control its simulators. Have the user enter the five-minute code privately at the prompt from `simbox serve worker --pair https://their-console.example`. Never put the code in chat, arguments or logs. No inbound worker port is needed.
- Check **Remote worker** separately from **Host Capabilities**. With permission, select the intended device, boot, observe changing frames and verify a control. Report synthetic tests separately from real boots. Leave current workloads intact. Explain automatic retries, `simbox serve worker` after a stop, and **Revoke access** to unpair. Disconnecting does not stop an existing device or billing.

## Hand off

Give the user the console URL or tunnel command, private sign-in instructions, verified capabilities, anything untested, storage lifetime, ongoing costs and how to stop billing. Mention any separately billed disks. Invite [feedback](https://github.com/anshpay/simbox/issues/new?template=deployment.yml). The user can review the console report or run `simbox serve check --export-report` inside the deployment. Never submit feedback automatically.
