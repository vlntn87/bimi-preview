# BIMI Preview (Netlify)

Files: index.html (the app), netlify/functions/bimi.js (domain lookup), netlify.toml.
No build step and no dependencies.

## Deploy with GitHub (most reliable)
1. Put this folder in a new GitHub repo.
2. Netlify > Add new site > Import from Git > pick the repo. Leave the build command empty; publish directory ".".
3. Open the generated URL. Every push to GitHub redeploys.

## Deploy with the CLI (no GitHub)
    npm i -g netlify-cli
    netlify deploy --prod --dir=. --functions=netlify/functions

## Notes
- Drag-and-drop at app.netlify.com/drop publishes index.html but may not publish the function. If Look up
  says it is unavailable, use one of the methods above. Uploading SVGs works either way.
