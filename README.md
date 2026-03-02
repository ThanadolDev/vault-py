# vault-py 🔐

A secure Python vault for storing and serving `.env` files to your applications.

## Features

- **Encrypted storage** — env files are encrypted at rest using Fernet (AES-128-CBC)
- **Web interface** — drag-and-drop upload, manage vaults and API keys
- **API key auth** — scoped keys (per-vault or global) for other services
- **REST API** — fetch env files from any language/framework

## Quick Start

```bash
# 1. Clone & install
git clone https://github.com/your-username/vault-py
cd vault-py
pip install -r requirements.txt

# 2. Configure
cp .env.example .env
# Edit .env — set ADMIN_PASSWORD and SECRET_KEY

# 3. Run
python run.py
# → http://localhost:8000
```

Default admin password: `changeme` (change it in `.env` before deploying!)

## Usage

### Web Interface

1. Open `http://localhost:8000`
2. Login with your admin password
3. Create a vault (e.g. `my-app`)
4. Upload your `.env` file
5. Create an API key scoped to that vault
6. Use the key in your other applications

### Fetch env in your app

**Bash:**
```bash
curl -s -H "X-API-Key: vk_..." http://your-server/api/env/my-app \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['content'])" > .env
```

**Python:**
```python
import requests

resp = requests.get(
    "http://your-server/api/env/my-app",
    headers={"X-API-Key": "vk_..."}
)
env_content = resp.json()["content"]
with open(".env", "w") as f:
    f.write(env_content)
```

**Node.js:**
```js
const resp = await fetch("http://your-server/api/env/my-app", {
  headers: { "X-API-Key": process.env.VAULT_API_KEY }
});
const { content } = await resp.json();
require("fs").writeFileSync(".env", content);
```

## API Reference

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/vaults` | Admin | List all vaults |
| `POST` | `/api/vaults` | Admin | Create vault |
| `PUT` | `/api/vaults/{name}/content` | Admin | Update vault content |
| `POST` | `/api/vaults/{name}/upload` | Admin | Upload .env file |
| `DELETE` | `/api/vaults/{name}` | Admin | Delete vault |
| `GET` | `/api/keys` | Admin | List API keys |
| `POST` | `/api/keys` | Admin | Create API key |
| `DELETE` | `/api/keys/{id}` | Admin | Delete API key |
| `PATCH` | `/api/keys/{id}/toggle` | Admin | Enable/disable key |
| `GET` | `/api/env/{vault_name}` | API Key | **Fetch env file** |

Admin endpoints use HTTP Basic Auth (`admin:<password>`).
The `/api/env/{vault_name}` endpoint requires `X-API-Key` header.

Interactive docs: `http://localhost:8000/docs`

## Security Notes

- Change `ADMIN_PASSWORD` and `SECRET_KEY` before deploying
- Run behind HTTPS in production (nginx/caddy reverse proxy)
- The `vault.db` and `.env` files are in `.gitignore` — never commit them
- API keys are hashed (bcrypt) before storage — raw keys are shown only once
