"""Which logins are stored on this computer. Only whether each one is there, never what it says."""

import glob
import os
import re
from typing import List, NamedTuple

from .places import Computer


class Login(NamedTuple):
    name: str
    path: str
    fix: str


# name, how to replace it, where it is kept, and a word that must be in the file (for files that
# often exist without holding a login).
#   ~ home   @C ~/.config or %APPDATA%   @A Mac's Application Support   %X% Windows folders
STORES = [
    ("GitHub CLI", "https://github.com/settings/applications",
     ["@C/gh/hosts.yml", "%APPDATA%/GitHub CLI/hosts.yml"], ""),
    ("Git passwords", "https://github.com/settings/tokens", ["~/.git-credentials", "@C/git/credentials"], ""),
    ("SSH keys", "https://github.com/settings/keys, and your servers", ["~/.ssh/id_*", "~/.ssh/*.pem"], ""),
    ("GPG keys", "make a new key and revoke the old one", ["~/.gnupg/private-keys-v1.d/*.key"], ""),
    ("GitHub Copilot", "https://github.com/settings/applications",
     ["@C/github-copilot/apps.json", "@C/github-copilot/hosts.json", "%LOCALAPPDATA%/github-copilot/apps.json"], ""),
    ("npm", "npmjs.com > Access Tokens, or: npm token list", ["~/.npmrc"], r"_auth(?:Token)?\s*=|_password\s*="),
    ("PyPI", "https://pypi.org/manage/account/", ["~/.pypirc"], r"password\s*="),
    ("RubyGems", "https://rubygems.org/settings/edit", ["~/.gem/credentials", "~/.local/share/gem/credentials"], ""),
    ("crates.io", "https://crates.io/settings/tokens", ["~/.cargo/credentials.toml", "~/.cargo/credentials"], ""),
    ("AWS", "https://console.aws.amazon.com/iam/",
     ["~/.aws/credentials", "~/.aws/sso/cache/*.json", "~/.aws/login/cache/*"], ""),
    ("Google Cloud", "gcloud auth revoke --all, and new service account keys",
     ["@C/gcloud/credentials.db", "@C/gcloud/application_default_credentials.json",
      "%APPDATA%/gcloud/credentials.db", "%APPDATA%/gcloud/application_default_credentials.json"], ""),
    ("Azure", "https://mysignins.microsoft.com > sign out everywhere",
     ["~/.azure/msal_token_cache.*", "~/.azure/accessTokens.json"], ""),
    ("Kubernetes", "new credentials for every cluster in the file", ["~/.kube/config"], ""),
    ("Docker", "https://app.docker.com/settings", ["~/.docker/config.json"], r'"auth"\s*:\s*"'),
    ("Claude Code", "https://platform.claude.com/settings/keys, and log out everywhere",
     ["~/.claude/.credentials.json", "~/.claude.json"], r"claudeAiOauth|oauthAccount|accessToken"),
    ("Codex and OpenAI", "https://platform.openai.com/api-keys, and log out everywhere", ["~/.codex/auth.json"], ""),
    ("Gemini CLI", "https://myaccount.google.com/connections", ["~/.gemini/oauth_creds.json"], ""),
    ("Cursor", "sign out of all sessions in your Cursor account",
     ["@C/Cursor/User/globalStorage/state.vscdb", "@A/Cursor/User/globalStorage/state.vscdb",
      "%APPDATA%/Cursor/User/globalStorage/state.vscdb"], ""),
    ("Hugging Face", "https://huggingface.co/settings/tokens", ["~/.cache/huggingface/token"], ""),
    ("Vault", "revoke the token on your Vault server", ["~/.vault-token"], ""),
    ("Terraform", "https://app.terraform.io/app/settings/tokens", ["~/.terraform.d/credentials.tfrc.json"], ""),
    ("Cloudflare", "https://dash.cloudflare.com/profile/api-tokens",
     ["@C/.wrangler/config/default.toml", "~/.wrangler/config/default.toml", "@A/.wrangler/config/default.toml"], ""),
    ("Vercel", "https://vercel.com/account/tokens",
     ["~/.local/share/com.vercel.cli/auth.json", "@A/com.vercel.cli/auth.json",
      "%APPDATA%/com.vercel.cli/Data/auth.json"], ""),
    ("Netlify", "https://app.netlify.com/user/applications",
     ["@C/netlify/config.json", "@A/netlify/config.json", "%APPDATA%/netlify/Config/config.json"], "token"),
    ("Fly.io", "https://fly.io/user/personal_access_tokens", ["~/.fly/config.yml"], "token"),
    ("DigitalOcean", "https://cloud.digitalocean.com/account/api/tokens",
     ["@C/doctl/config.yaml", "@A/doctl/config.yaml"], "token"),
    ("Supabase", "https://supabase.com/dashboard/account/tokens", ["~/.supabase/access-token"], ""),
    ("Stripe CLI", "https://dashboard.stripe.com/apikeys", ["@C/stripe/config.toml"], "key"),
    ("Passwords in .netrc", "every site named in the file", ["~/.netrc", "~/_netrc"], r"password"),
    ("Postgres passwords", "every database named in the file", ["~/.pgpass", "%APPDATA%/postgresql/pgpass.conf"], ""),
    ("Shell history", "any password or key you typed in a terminal",
     ["~/.bash_history", "~/.zsh_history", "~/.local/share/fish/fish_history",
      "%APPDATA%/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"], ""),
    ("Browser passwords", "every account saved in it, starting with email and bank",
     ["@A/Google/Chrome/*/Login Data", "@C/google-chrome/*/Login Data", "@C/chromium/*/Login Data",
      "%LOCALAPPDATA%/Google/Chrome/User Data/*/Login Data", "@A/Microsoft Edge/*/Login Data",
      "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Login Data", "@A/BraveSoftware/Brave-Browser/*/Login Data",
      "@C/BraveSoftware/Brave-Browser/*/Login Data", "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Login Data",
      "~/.mozilla/firefox/*/logins.json", "@A/Firefox/Profiles/*/logins.json",
      "%APPDATA%/Mozilla/Firefox/Profiles/*/logins.json"], ""),
    ("Crypto wallets", "move the money to a new wallet made on a clean device",
     ["@C/solana/id.json", "~/.ethereum/keystore/*", "~/.bitcoin/wallet.dat", "~/.electrum/wallets/*",
      "@C/Exodus/exodus.wallet", "@A/Exodus/exodus.wallet", "%APPDATA%/Exodus/exodus.wallet",
      "@A/Google/Chrome/*/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn",
      "@C/google-chrome/*/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn",
      "%LOCALAPPDATA%/Google/Chrome/User Data/*/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn"], ""),
]


def stored(pc: Computer, env_files: int = 0) -> List[Login]:
    out = []
    for name, fix, places, word in STORES:
        for place in places:
            hit = next((p for p in _expand(pc, place) if _holds(p, word)), None)
            if hit:
                out.append(Login(name, hit, fix))
                break
    if env_files:
        out.append(Login("Keys in .env files", f"{env_files} files in your projects",
                         f"every key in {env_files} .env file{'s' if env_files > 1 else ''}"))
    return out


def _expand(pc: Computer, place: str) -> List[str]:
    head, _, rest = place.partition("/")
    if head == "~":
        base = pc.home
    elif head == "@C":
        base = pc.env.get("XDG_CONFIG_HOME") or pc.under_home(".config")
    elif head == "@A":
        if pc.system != "mac":
            return []
        base = pc.under_home("Library", "Application Support")
    elif pc.system == "windows":
        base = {"%APPDATA%": pc.appdata, "%LOCALAPPDATA%": pc.localappdata}[head]
    else:
        return []
    path = os.path.join(glob.escape(base), *rest.split("/"))
    return sorted(p for p in glob.glob(path) if not p.endswith(".pub"))


def _holds(path: str, word: str) -> bool:
    try:
        if os.path.isdir(path):
            return True
        if os.path.getsize(path) == 0:
            return False
        if not word:
            return True
        with open(path, encoding="utf-8", errors="replace") as fh:
            return re.search(word, fh.read(200000)) is not None
    except OSError:
        return False
