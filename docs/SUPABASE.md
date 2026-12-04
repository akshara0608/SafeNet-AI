# Using Supabase as the database

SafeNet AI only needs a PostgreSQL connection string in `DATABASE_URL`.
It does not use Supabase Auth, Storage or the API keys; accounts are
handled by the app itself.

## 1. Create the project

1. Sign in at https://supabase.com and create a new project (the free
   plan is enough).
2. Pick the region closest to your Vercel function region. Vercel runs
   functions in Washington, D.C. (`iad1`) by default, so a US East
   Supabase region keeps every query short. If you change the Vercel
   function region, match it.
3. Set a database password and keep it in your password manager. You
   need it in step 2.

## 2. Copy the Transaction pooler connection string

In the project, click **Connect** and choose the **Transaction pooler**
connection string. It looks like:

```
postgresql://postgres.<project-ref>:[YOUR-PASSWORD]@aws-0-<region>.pooler.supabase.com:6543/postgres
```

Replace `[YOUR-PASSWORD]` with the database password. If the password
contains characters such as `@`, `:`, `/`, `?` or `#`, URL-encode them
(for example `@` becomes `%40`) or the URL will not parse.

Why the Transaction pooler:

- Vercel runs the app as short-lived function instances, sometimes
  several at once. The Transaction pooler (port 6543) is built for
  that: each instance borrows a database connection only while a query
  runs. The app turns off prepared statements, which this pooler does
  not support.
- The **Direct connection** host (`db.<project-ref>.supabase.co`) is
  IPv6 only unless you buy Supabase's IPv4 add-on, and Vercel functions
  connect over IPv4, so it fails from Vercel.

The app adds `sslmode=require` automatically for remote hosts, so the
connection is always encrypted.

## 3. Add it to Vercel

In the Vercel dashboard, open the project, then **Settings**,
**Environment Variables**, add `DATABASE_URL` with the string from
step 2 for Production and Preview, and redeploy.

## 4. Check it worked

1. The function logs show no database errors.
2. In Supabase, **Table Editor** lists `users`, `scans` and
   `settings`, each with row level security enabled.
3. Create an account on your deployed dashboard and scan a URL. The
   new rows appear in `users` and `scans`.
4. Redeploy. You stay signed in and your history is still there.

## Security notes

- **Data API:** Supabase publishes tables in the `public` schema
  through its REST Data API. On startup the app enables row level
  security with no policies on every table, which denies the `anon`
  and `authenticated` roles every row, while the app itself (the table
  owner) is unaffected. If you do not use the Data API for anything
  else, you can also switch it off in the project's API / Data API
  settings.
- **Keep `DATABASE_URL` secret.** It contains the database password.
  Store it only in Vercel's environment variables, never in the
  repository.
- **Never paste the `service_role` key anywhere in this project.** The
  app does not need it.

## Free plan limits to know about

- Free projects are paused after 1 week of inactivity. While paused,
  sign-in and saved scans fail. Restore the project from the Supabase
  dashboard, or upgrade to stop pausing.
- The free database holds 500 MB. One scan is about 1 KB, and scans
  older than 90 days are deleted automatically
  (`SAFENET_RETENTION_DAYS`).
- There are no automatic backups on the free plan. Take your own now
  and then:

```bash
pg_dump "$DATABASE_URL" --no-owner --format=custom --file=safenet-backup.dump
```

Use the Session pooler string (port 5432) for `pg_dump`; the
Transaction pooler does not support it.
