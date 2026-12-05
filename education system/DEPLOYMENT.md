# EduCare setup and deployment

EduCare uses Flask and SQLite. Staff pages require an account. Admins create staff and student accounts; there is no public registration. Students sign in with their USN and password and can view only their own attendance and marks. Passwords are stored as hashes.

## Run on your laptop

1. Install Python 3.10 or newer.
2. Open PowerShell in this project folder and install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

3. Create a private `.env` file beside `app.py`. Set `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD`; the username must contain 3–64 letters, numbers, dots, underscores, or hyphens, and the password must be at least 12 characters. Do not share or commit `.env`.
4. Start the app:

   ```powershell
   python app.py
   ```

5. Open `http://127.0.0.1:5000/`. Sign in with the initial admin credentials. Create staff/student accounts from **Accounts**.

The initial admin is created only when the database has no admin. If one already exists, changing the bootstrap values will not reset that account's password. Use the signed-in **Password** page or the admin account controls to reset passwords.

## PythonAnywhere hosting

1. Upload the project files to your PythonAnywhere account. Keep `students.db` private and upload it only if you need to bring existing records; make a backup first.
2. In the project folder on PythonAnywhere, create `.env` based on `.env.example`. Set:
   - `APP_ENV=production`
   - `FLASK_SECRET_KEY` to a new, private random value
   - `SESSION_COOKIE_SECURE=true`
   - `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD` if the database does not already contain an admin
3. Generate a secret key in the PythonAnywhere console:

   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

   Put the result in `.env`; do not paste it into source code or commit it.
4. Create a virtual environment using the Python version selected for the web app, then install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

5. In PythonAnywhere's **Web** tab, create a manual Flask web app and select that virtual environment.
6. Edit the WSGI configuration file to add the project folder and import the Flask application:

   ```python
   import sys
   project_directory = "/home/YOUR_USERNAME/education-system"
   if project_directory not in sys.path:
       sys.path.insert(0, project_directory)
   from wsgi import application
   ```

   Replace the example path with the actual directory on your account. The application loads `.env` from the directory containing `app.py`.
7. Reload the web app and visit its HTTPS address. Keep a separate, access-controlled backup of the SQLite database.

Hosting is not automatic: you must use your own PythonAnywhere account to complete these steps. Never publish real student names, addresses, phone numbers, attendance, or marks.

## Demo hosting

Vercel uses temporary, instance-local storage for SQLite in this project. Records may disappear or differ between instances, so use it only for non-sensitive demonstrations—not real student data. For a live school deployment, use persistent storage and HTTPS.

## Render hosting

The root `render.yaml` configures a Render web service with Gunicorn, HTTPS-only session cookies, a generated Flask secret, and a persistent disk for SQLite. The persistent disk requires a paid Render instance; do not remove it or point `DATABASE_PATH` outside its mount for real student records.

1. Push the project source to a private Git repository. The local `.env` and `students.db` are excluded; never add real student data or secrets to Git.
2. In Render, create a Blueprint from that repository and review the `educare` service. Enter a new `INITIAL_ADMIN_USERNAME` and a unique `INITIAL_ADMIN_PASSWORD` of at least 12 characters as private environment values when prompted.
3. Deploy, then open the HTTPS URL Render provides and sign in with those bootstrap credentials. Change the initial password after sign-in.
4. The deployed database starts empty. If you need existing student records, migrate them only through a private, access-controlled process and make verified backups. Do not upload the database to a public repository or use Vercel's temporary SQLite storage.

## Optional WhatsApp parent alerts

Install dependencies from `requirements.txt`, then set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, and either `TWILIO_PHONE_NUMBER` for SMS or `TWILIO_WHATSAPP_FROM` for WhatsApp in the private `.env` file. Parent numbers must include the country code. Sandbox recipients must join the Twilio WhatsApp Sandbox, and production messages may require an approved template. Without valid Twilio credentials and a sender, alerts are only recorded in EduCare and are not sent; the report shows the delivery state. Delivery failures are logged by the app. Never commit or share the Twilio token.
