# Civic Complaint Tracker

A web app that lets citizens report local problems such as broken roads, garbage, water and electricity issues, and follow each complaint until it is fixed. Admins can see every complaint and update its status.

Built with **Flask**, **SQLite**, **HTML** and **CSS** as a college mini project.

## The problem it solves

People report civic issues but rarely hear back. This project gives them a simple place to report a problem with a photo and location, and to see exactly where it stands: Submitted, In Progress or Resolved.

## Features

**Citizens**
- Register and log in
- Report a problem with a title, category, location, details and an optional photo
- Track each complaint with a progress tracker and read the official remarks
- See only their own complaints
- Change their password

**Admins**
- Dashboard showing all complaints from all users
- Counts by status and a chart by category
- Filter complaints by category and status
- Update a complaint's status and add remarks for the citizen

**Owner (main admin)**
- Make other users admins, or remove their admin access, from the Users page
- Other admins cannot manage users

## Security

- Passwords are stored as hashes, never as plain text
- New accounts are always created as citizens
- The user's role is checked in the database on every admin page
- Admin pages return 403 Forbidden for non-admins
- Photo uploads are limited to image files up to 5 MB
- The session secret key is generated randomly and kept out of the code (`secret.key`)

## Tech stack

| Part | Technology |
|---|---|
| Backend | Python, Flask |
| Database | SQLite |
| Frontend | HTML, CSS, Jinja templates |

## Project structure

```
Mini-Project/
├── app.py                  # routes, database and login logic
├── requirements.txt
├── static/
│   ├── style.css
│   └── uploads/            # complaint photos
└── templates/
    ├── base.html
    ├── login.html
    ├── register.html
    ├── submit.html
    ├── my_complaints.html
    ├── admin.html
    ├── users.html
    └── password.html
```

## How to run (Windows)

1. Install Python 3.
2. Open a terminal in the project folder and run:

```
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
python app.py
```

3. Open http://127.0.0.1:5000 in your browser.

If PowerShell blocks the activate script, run this first:

```
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

## Default admin login

- Email: `admin@example.com`
- Password: `admin123`

This account is created automatically the first time the app runs. Log in and change the password from the **Password** page.

## Screenshots

| Login | Admin dashboard |
|---|---|
| ![Login](screenshots/login.png) | ![Dashboard](screenshots/dashboard.png) |

| Report a problem | My complaints |
|---|---|
| ![Report](screenshots/report.png) | ![My complaints](screenshots/my-complaints.png) |

## Future improvements

- Map view with a pin for each complaint
- Email notifications when the status changes
- Search and sorting on the admin dashboard
- Separate admin roles for each department
- Deployment with a live link

## License

Made for educational purposes.
