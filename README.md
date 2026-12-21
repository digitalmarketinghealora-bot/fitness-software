# Fitness Certificate Platform (Netlify)

One site, two portals (Staff / Manager-Doctor). Staff create and edit certificates; the Manager/Doctor portal can view, edit, download, approve (adds signature + stamp) and delete.

## Deploy
1. Push this folder to GitHub (or drag-and-drop the folder in Netlify after running `npm install` locally is NOT enough; use Git deploy so functions build).
2. Netlify > Add new site > Import from Git. Build command: leave empty. Publish dir: `public` (already in netlify.toml).
3. Site settings > Environment variables:
   - `ANTHROPIC_API_KEY`  (from console.anthropic.com; reads the ID/passport photos)
   - `STAFF_PASSWORD`     (password for the Staff portal)
   - `MANAGER_PASSWORD`   (password for the Manager/Doctor portal)
   - `JWT_SECRET`         (any long random string, 32+ characters)
   - `ANTHROPIC_MODEL`    (optional, default claude-sonnet-4-6)
4. Deploy. Certificates are stored in Netlify Blobs (no separate database needed).

## Notes
- Blood pressure and all vitals are stored exactly as typed.
- Signature/stamp (public/assets) appear only after the Manager/Doctor approves. Editing a certificate resets it to Pending.
- Emirates ID/passport photos are sent to the Anthropic API for reading and are not stored by this site.

## Certificate numbers and seal
- Every certificate gets a unique number (HEA001, HEA002, ...) the first time it is saved. Editing a certificate keeps its number. Older certificates get a number the first time they are downloaded or approved.
- To add the seal, upload your seal image as `public/assets/seal.png` (or `seal.jpg`). It is placed at the bottom right of the signature row, only on approved certificates. No seal file means no seal is drawn.
