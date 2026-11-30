# Publish LANIS in ChatGPT

LANIS uses its existing plugin identity in the OpenAI portal when uploading
a corrected package.

## Prepared source

- `plugins/lanis/plugin.json` provides the listing, starter prompts, five
  positive and three negative review cases, and release notes.
- `chatgpt-app-submission.json` provides the matching copy and cases for JSON import.
- `plugins/lanis/assets/icon.png`: canonical red LANIS mark, 512 × 512 PNG.
- Packaging scripts have been discontinued; verify discovery and package contents manually.
- Verify metadata failure paths, archive inventory, icon references and
  review-case inventory manually; the builder and its tests were discontinued.

The German base listing describes actual capabilities and limitations. User prompts
use ordinary school questions without requiring a platform name or app mention. The
category is Education & Research. Website and GitHub support page are public.
Do not attach school data or credentials to a GitHub issue.

## Resubmission after the 0.1.1 review

LANIS helps people with authorized Schulportal Hessen accounts plan their school
day. The personal exam schedule comes from Lerngruppen. The school calendar is
useful for calendar events and for additional details about a specific event.
Which modules are available depends on the school and the account.

- **1.3 Listing.** The package, German translation, JSON import and optional
  English copy describe school workflows and connection controls. Review the
  dashboard draft after upload for old listing text carried over from 0.1.1.
- **2.1 Publisher.** Select the authorized verified individual in the owning
  OpenAI organization. Set that exact display name as `interface.developerName` in the
  upload ZIP while packaging manually.
  The directory displays the selected verified identity. Check that the
  website, support and legal pages make the publisher relationship clear.
  Keep identity documents in the verification flow.
- **4.2 Calendar and exam data.** MCP responses allowlist the fields needed for
  scheduling. Calendar lists include event references, dates, times and
  scheduling facts. The single-event tool adds the selected description as plain
  text. The calendar overview includes its default view reference and category
  names and IDs. Calendar access keys, export links, raw upstream data and
  structured teacher identifiers are omitted. The personal exam schedule
  includes course, assessment type, date, period and duration where available.
  OAuth grant and module checks still apply. Descriptions and titles are written
  by schools and can themselves contain personal information.

Keep the existing plugin identity and Germany (`DE`) availability. Use the
portal's version instructions for the rejected draft.

## Before resubmitting

1. Confirm that the publisher is authorized to integrate with Schulportal
   Hessen and ask OpenAI how its unofficial connector rule applies to LANIS.
   Section 3.5 is a separate directory eligibility question. Describe LANIS's
   school planning workflows, independent operation and upstream connection
   accurately. If directory eligibility cannot be established, keep the focus on
   LANIS itself and authorized private connections.
2. Review the full tool inventory that OpenAI scans under the requested OAuth
   scopes. Personal meeting links, absence details, full profiles, messages and
   attachments can expose sensitive or access-bearing information. In
   particular, verify whether meeting links grant access and whether absence
   data includes health reasons. Separate consent permits access within LANIS.
   Assess what the public plugin can process under §4.2 before offering those
   scopes. If necessary, design and test a narrower public MCP integration with
   server-enforced capabilities. Compare the scanned tool hints with OpenAI's
   current definitions, especially for operations bounded to a private account.
3. Verify the deployed legal URLs and their disclosures against the tools
   offered in the portal. The current privacy policy has a section on external
   agents and describes the permissions, data recipients and revocation.
4. After an authorized deployment, rescan the live MCP tools in the portal.
   Use the same MCP origin as the rejected draft and verify public OAuth
   discovery, browser consent, tool access, and revocation. If the portal
   requests a domain challenge, configure the exact public challenge as
   `LANIS_OPENAI_APPS_CHALLENGE`.
5. Use the fictional LANIS reviewer account and run the five positive and
   three negative cases in ChatGPT. The December 2026 regression cases use a
   fixed fictional Politics and Economics exam on December 15. Inspect the
   calendar list and detail responses as well as the assistant's text. Also
   check a permitted real-school request because the sample and live calendar
   use different data sources. The live calendar adapter documents current/next
   school-year selectors, while the MCP input is a calendar year. Confirm actual
   coverage when checking live data. Treat missing coverage as unavailable.
6. Record the working connection, exam and homework flows, and revocation.
   Keep sign-in details off screen. Put the accessible walkthrough URL in
   `extensions.com.openai.review.demo_recording_url`. Provide reviewer sign-in
   instructions and demo credentials through the portal's private review fields.

The backend and OAuth integration tests cover the response shape and the demo
fixture. End-to-end ChatGPT conversations and production behavior still require
verification after deployment.

## Build and submit

Package against the MCP issuer already associated with the rejected draft.

Save the exact publisher name shown in OpenAI as one line in
`~/.config/lanis/chatgpt-publisher-name` with mode `0600`, or another private
file outside the checkout. Copy it into `interface.developerName` only in the
packaged manifest. Keep the upload ZIP outside Git because it contains the
publisher name.

Package the reviewed source in `plugins/lanis/` after manually verifying live
OAuth discovery, dynamic registration, issuer and scope shapes. The archive must
contain only `lanis/plugin.json`, `lanis/mcp.json` and `lanis/assets/icon.png`.
Create `lanis/mcp.json` in the temporary packaging directory; it is not a
checked-in source file. Read the verified issuer's OAuth authorization-server
metadata and protected-resource metadata. Set `mcpServers.lanis.url` to the
protected-resource metadata's `resource` (the deployed HTTPS `/mcp` endpoint),
and set `defaultScopes` to the authorization-server metadata's actual
`scopes_supported` array. Verify that both metadata documents identify the
intended issuer and that dynamic client registration is supported. Use this
structure, replacing both placeholders with those verified values:

```json
{
  "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
  "mcpServers": {
    "lanis": {
      "type": "streamable-http",
      "url": "<verified resource>",
      "extensions": {
        "com.openai": {
          "auth": {
            "type": "oauth",
            "client": {"mode": "dcr"},
            "defaultScopes": ["<deployed scope>"]
          }
        }
      }
    }
  }
}
```

Inspect the manifest in the actual ZIP. Never use fake discovery to create a
purported production upload.

Use the official **With MCP** submission path and existing plugin identity.
Upload the complete package, select the verified publisher, verify imported
metadata, connect OAuth, verify the domain and scan the tools. Enter reviewer
access privately. Resolve setup errors, execute the saved cases, and complete
legal attestations yourself. Submit for review when ready; publication after
approval is a separate action.

Official references

- [Plugin guidelines](https://developers.openai.com/plugins/plugin-guidelines)
- [Upload and submit your plugin](https://developers.openai.com/plugins/deploy/submission)
- [Remote MCP server review requirements](https://developers.openai.com/plugins/deploy/app-review)

## Connector identity and account capabilities

The MCP server advertises the canonical red LANIS icon from `/agent-icon.png`,
with a same-origin `/favicon.ico` fallback and the configured LANIS UI website.
The package uses the same icon. A connector client may cache favicons or ignore
MCP icons; publishing the metadata does not certify a provider or force a client
UI refresh. Reconnect/recreate a cached connector when checking new branding.

OAuth dynamic registration supplies a display name; it does not verify ownership
of that name. Consent always shows the actual callback host. Operators may
explicitly pin independently verified client identities with
`LANIS_AGENT_TRUSTED_CLIENTS`, a JSON object keyed by registered client ID:

```json
{"independently-verified-client-id":{"name":"Claude","redirect_uris":["https://claude.ai/the-exact-registered-callback"]}}
```

Use the real registered callback, not the illustrative URL above. Verify the
provider and client ID independently before configuring it. Exact client ID and
full callback URI must both match; a familiar name or hostname alone never
establishes verification. Unconfigured clients remain usable without a false
verification claim. Custom backend operators control their own trust pins.

MCP discovery intersects OAuth scopes with a fresh account app manifest. Each
portal tool declares its specific module dependency, including different modules
sharing a scope (e.g. timetable/substitutions and courses/Lerngruppen). Calls
check the same dependency again under the account lifecycle lease, so cached
client tool lists cannot bypass access checks. Module discovery failures hide
portal tools and report unavailable data, rather than implying empty results.
The manifest is read without opening external apps or following SSO redirects.

`lanis_exams` reads the structured Lerngruppen schedule for personal Klausuren,
Klassenarbeiten and Lernkontrollen. It labels the source and sorts by date.
School calendar entries can supplement these dates. State which source was
used and leave unknown dates and coverage unspecified.

### Module coverage

| Account module | Agent integration |
| --- | --- |
| Mein Unterricht | Courses, homework, completion, grades/attendance with separate scopes, submissions |
| Lerngruppen | Study groups and dedicated structured exam list |
| Stundenplan | Timetable and personal recurring lesson edits |
| Vertretungsplan | Portal substitutions |
| DSBmobile | School-configured plan, only for the configured school |
| Kalender | Views, events and individual event details |
| Nachrichten | Headers, cached reads, explicit opening/mark-read, recipients, send/reply |
| Dateispeicher | Browse, search and bounded file reads |
| Dateiverteilung | Overview and bounded download reads |
| Oberstufenwahl | Election overview, forms and explicit submissions |
| Videokonferenz | Fresh rooms and personal join links under `meetings:read`; no automatic joining |
| Benutzerverwaltung | Own-account profile; never operator/admin functions |

`lanis_modules` lists the account's portal app names without opening apps or
returning potentially signed external URLs. `integrated` describes server support,
not an OAuth grant: use `lanis_connection.available_tools` for the actual callable
capabilities. External school apps such as Moodle are listed as accessible but
without a dedicated integration. This must not be described as missing account
access. The regression suite compares the backend's supported module registry
with MCP coverage so a new backend module cannot silently be omitted.

Existing connections must reconnect to approve the new `meetings:read` permission;
an existing grant never acquires extra permissions automatically. Personal meeting
join links are sensitive: `meetings:read` is available through Full or an explicit
Custom selection, and is excluded from Restricted.
