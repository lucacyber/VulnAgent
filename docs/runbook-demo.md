# Demo runbook: AWS EC2 + Shirudo target

How to stand up the environment used for the live demonstration. Everything in this
project also runs offline on a laptop; this runbook is only needed to show the *real*
Tenable and Shirudo integrations.

> **Read this first.** Shirudo was released on 23 November 2026 and is **pre-release**.
> Its quickstart builds the tool from a source checkout rather than installing a
> release, and the build needs a substantial toolchain: a C compiler, `make`,
> `pkg-config`, clang and LLVM 23 with the BPF target, OpenSSL 3.5 or later, libelf,
> zlib, libcurl 7.75+, tpm2-tss and LuaJIT. The documented walkthrough also fetches a
> CI test kernel rather than using the distribution kernel, and runs the target inside
> a KVM virtual machine with a software TPM (`swtpm`). Budget a full day for step 3 and
> keep the `simulated` adapter as the fallback: the rest of the system is designed so
> that the demonstration still works without it.

---

## 0. What you end up with

| host | role | notes |
|---|---|---|
| laptop | harness + Ollama | the model never leaves your machine |
| `ec2-app` | MCP server + PostgreSQL | private subnet, reachable over SSM or a bastion |
| `ec2-target` | Shirudo + a deliberately vulnerable lab service | needs KVM, so a `*.metal` or nested-virtualisation-capable instance |

See [`docs/diagrams/06-deployment.png`](diagrams/06-deployment.png).

Cost order of magnitude: two `t3.small` instances left running for a month are a few
tens of euros. Stop them between sessions; the demo state lives in the database volume.

---

## 1. Network and instances

```bash
# One VPC, one private subnet, no public IP on either instance.
# Access through AWS Systems Manager Session Manager, so no inbound rule at all.

aws ec2 run-instances \
  --image-id <al2023-x86_64>       --instance-type t3.small \
  --iam-instance-profile Name=SSMInstanceProfile \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=ec2-app}]'

aws ec2 run-instances \
  --image-id <ubuntu-24.04-x86_64> --instance-type t3.small \
  --iam-instance-profile Name=SSMInstanceProfile \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=ec2-target}]'
```

Security groups: `ec2-app` may reach `ec2-target` on TCP/22 and the internet on TCP/443
through a NAT gateway. Nothing else is open. Shirudo needs no inbound port on the
target: it is a one-shot CLI and nothing on the target listens for connections.

> **Check before you choose the instance type.** The Shirudo workflow described in the
> upstream quickstart needs `/dev/kvm`, which rules out most shared EC2 instance types.
> If you intend to follow the quickstart as written, use a `.metal` instance for
> `ec2-target`, or run that VM on a local machine instead. If you install Shirudo
> directly on the host rather than in a test VM, follow the upstream *Install* page and
> verify the kernel requirements there; do not assume the stock Ubuntu kernel will do.

---

## 2. `ec2-app`: database, MCP server, agent

```bash
sudo dnf install -y git python3.11 docker
sudo systemctl enable --now docker

git clone https://github.com/<your-account>/vulnagent-mcp.git
cd vulnagent-mcp
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e ".[shirudo,postgres]"

cp .env.example .env
# edit .env:
#   VULNAGENT_DB_URL=postgresql+psycopg://vulnagent:<password>@127.0.0.1:5432/vulnagent
#   MCP_TRANSPORT=streamable-http
#   MCP_HOST=0.0.0.0
#   MCP_BEARER_TOKEN=<openssl rand -hex 32>

echo "POSTGRES_PASSWORD=<password>" >> .env
docker compose up -d
python scripts/generate_fixtures.py
vulnagent seed --recreate-schema
```

Run the server under systemd so it survives a disconnect:

```ini
# /etc/systemd/system/vulnagent-mcp.service
[Unit]
Description=Vulnerability management MCP server
After=network-online.target docker.service

[Service]
Type=simple
User=ec2-user
WorkingDirectory=/home/ec2-user/vulnagent-mcp
EnvironmentFile=/home/ec2-user/vulnagent-mcp/.env
ExecStart=/home/ec2-user/vulnagent-mcp/.venv/bin/python -m vulnagent.mcp_server.server \
          --transport streamable-http --host 0.0.0.0 --port 8765
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/home/ec2-user/vulnagent-mcp/data /home/ec2-user/vulnagent-mcp/logs

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now vulnagent-mcp
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/mcp   # expect 4xx, not a refused connection
```

### Reaching it from the laptop

```bash
aws ssm start-session --target <instance-id> \
  --document-name AWS-StartPortForwardingSession \
  --parameters 'portNumber=8765,localPortNumber=8765'

export LLM_PROVIDER=ollama LLM_MODEL=qwen2.5:7b
vulnagent ask "Quali asset internet-facing hanno un finding P1?" --mcp http://127.0.0.1:8765/mcp
```

---

## 3. `ec2-target`: Shirudo and a vulnerable lab service

This is the step that depends on a pre-release project. Follow
<https://docs.shirudo.dev> as the source of truth and treat the commands below as the
shape of the procedure, not a transcript.

```bash
# toolchain (verify the exact package names against the upstream requirements page)
sudo apt update && sudo apt install -y build-essential pkg-config clang llvm \
  libelf-dev zlib1g-dev libcurl4-openssl-dev libtss2-dev luajit jq openssl \
  qemu-system-x86 swtpm swtpm-tools tpm2-tools cloud-image-utils libguestfs-tools

ulimit -l unlimited

git clone https://github.com/shirudo-dev/shirudo.git && cd shirudo
make && make shirudo-build
export PATH="$PWD:$PWD/tools/shirudo-build:$PATH"
shirudo version && shirudo status
```

Generate the operator signing key and build the first shield:

```bash
shirudo genkey --keys-dir ~/shield-keys
shirudo build testing/fixtures/basic.bpf.c \
  --keys-dir ~/shield-keys --vmlinux vendor/linux/vmlinux.h -o basic.upatch
shirudo upatch info basic.upatch
```

Build the **unload directive** at the same time. A shield is removed only with a second
signed artifact bound to its payload digest, and a shield built without one cannot be
rolled back:

```bash
PAYLOAD=$(shirudo upatch info --json basic.upatch | jq -r .payload_sha256)
shirudo build --unload basic --payload-sha256 "$PAYLOAD" \
  --keys-dir ~/shield-keys -o basic.unload.upatch
```

Load, list, attest, unload:

```bash
shirudo upatch load basic.upatch
shirudo upatch list

NONCE=$(openssl rand -hex 32)                       # generated by the verifier
shirudo attest --nonce="$NONCE" --output=/tmp/ev.json
# verification belongs on the operator host, not the target:
shirudo attest verify --evidence=/tmp/ev.json --nonce="$NONCE" \
  --ak-name="$(jq -r .ak.name /tmp/ev.json)"

shirudo upatch unload basic.unload.upatch
```

Record the four values the catalogue needs - `upatch_ref`, `unload_ref`,
`payload_sha256`, `signature_key_id` - into `src/vulnagent/sidb/dataset.py`, then
reseed. The lab service to protect can be any process you can exploit safely in an
isolated subnet; the Elasticsearch scenario in the synthetic dataset mirrors the
example Cisco and OpenAI published with the launch.

### Point the MCP server at it

```bash
# in .env on ec2-app
VULNAGENT_REMEDIATION=shirudo
SHIRUDO_SSH_HOST=10.20.0.20
SHIRUDO_SSH_USER=ubuntu
SHIRUDO_SSH_KEY_PATH=/home/ec2-user/.ssh/shirudo-demo.pem
SHIRUDO_VERIFIER_BINARY=/usr/local/bin/shirudo   # verify evidence off the target
```

```bash
ssh-keyscan -H 10.20.0.20 >> ~/.ssh/known_hosts   # the adapter rejects unknown host keys
sudo systemctl restart vulnagent-mcp
vulnagent health
```

---

## 4. Tenable

Start the 60-day Tenable Vulnerability Management trial **close to the submission
date**, not before: the whole live integration stops working when it lapses.

1. In the Tenable console, *My Account -> API Keys -> Generate*. Copy both keys at
   once; the secret is not shown again.
2. Scan the two instances, or import a scan, so the export has something to return.
3. On `ec2-app`:

```bash
VULNAGENT_VULN_FEED=tenable
TENABLE_ACCESS_KEY=...
TENABLE_SECRET_KEY=...
```

```bash
sudo systemctl restart vulnagent-mcp
vulnagent ask "Sincronizza le vulnerabilità degli ultimi 7 giorni e prioritizzale"
```

The CMDB is keyed on `tenable_asset_uuid`, falling back to hostname and IP address.
Findings whose asset is not in the CMDB are counted as `unmatched_assets` and skipped
rather than silently creating a configuration item.

---

## 5. Before the demonstration

- [ ] `vulnagent health` reports both back-ends reachable.
- [ ] `vulnagent tools` lists nine tools, three marked `YES` for confirmation.
- [ ] `pytest -q` is green and `vulnagent scenarios` passes 15/15.
- [ ] One scripted run and one `--provider ollama` run captured, with their JSONL logs.
- [ ] Screenshots: the confirmation prompt, an approval, a denial, a tool error.
- [ ] `vulnagent report` exported for the cost table.
- [ ] A shield loaded and unloaded on `ec2-target`, with the attestation output saved.
- [ ] `AGENT_AUTO_APPROVE` is **false** everywhere.

## 6. Afterwards

```bash
aws ec2 terminate-instances --instance-ids <app> <target>
```

Revoke the Tenable API keys and delete the shield signing key.
