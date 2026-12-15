# Push Instructions for SovAgent

## After creating the repository on GitHub, run these commands:

```bash
cd "/Users/kaushiikvenkatesh/Documents/GitHub Repos/major project"

# Add your GitHub repository as remote (replace YOUR_USERNAME)
git remote add origin https://github.com/YOUR_USERNAME/sovagent.git

# Push to GitHub
git push -u origin main
```

## If you get an authentication error:

GitHub now requires Personal Access Tokens (PAT) instead of passwords.

### Generate a token:
1. Go to https://github.com/settings/tokens
2. Click "Generate new token (classic)"
3. Select scopes: `repo` (full control)
4. Copy the token

### Use the token when pushing:
When prompted for password, paste the token instead.

Alternatively, use SSH:
```bash
# Change remote to SSH
git remote set-url origin git@github.com:YOUR_USERNAME/sovagent.git

# Push
git push -u origin main
```

## Verify the push:
After pushing, visit: https://github.com/YOUR_USERNAME/sovagent

You should see:
- README.md
- PHASE_1_SUMMARY.md
- docs/ (ARCHITECTURE.md, POLICY_SCHEMA.md, CITATIONS.md)
- sovagent/ (core module)
- requirements.txt
