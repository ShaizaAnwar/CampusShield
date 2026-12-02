# CampusShield
### Confidential University Complaint & Incident Reporting System

CampusShield is a web-based university complaint and incident reporting system. It provides a centralized platform where students can submit complaints, case officers can manage assigned cases, auditors can review application activity, and system administrators can manage user accounts.

## 1. Project Features

CampusShield provides four user roles:

| Role | Features |
|---|---|
| Student | Register, log in, submit complaints, track complaints and manage profile |
| Case Officer | View assigned cases, investigate complaints and update case status |
| Auditor | View audit logs and review application activity |
| System Administrator | Manage user accounts, assign roles and manage complaint assignments |

### Main Modules

- User registration and login
- Complaint submission and tracking
- Complaint assignment and investigation
- Case status management
- Audit log viewing
- User and account management
- MongoDB Atlas database integration

## 2. Technologies Used

**Frontend**
- HTML5
- CSS3
- JavaScript
- Bootstrap 5

**Backend**
- Python
- Flask

**Database**
- MongoDB Atlas
- PyMongo

## 3. Project Requirements

Before running CampusShield, make sure you have:

- Python installed
- Visual Studio Code (recommended)
- Git installed
- Access to the shared MongoDB Atlas connection string
- An active internet connection

## 4. Project Structure

```text
CampusShield/
│
├── app.py
├── config.py
├── requirements.txt
├── README.md
├── .env.example
├── .gitignore
│
├── audit/
│
├── backend/
│   ├── routes/
│   ├── services/
│   └── utils/
│
├── database/
│   ├── connection.py
│   └── models/
│
├── frontend/
│   ├── templates/
│   └── static/
│
├── scripts/
│   └── create_demo_users.py
│
└── security/
```

## 5. How to Run CampusShield

Follow these steps to run the project on your local computer.

### Step 1: Clone the Repository

Open a terminal and run:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

Move into the project folder:

```bash
cd CampusShield
```

### Step 2: Create a Virtual Environment

```powershell
python -m venv .venv
```

### Step 3: Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 4: Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

### Step 5: Configure Environment Variables

Create a local `.env` file by copying the example:

```powershell
Copy-Item .env.example .env
```

Open `.env` and configure the following variables:

```env
FLASK_ENV=development
FLASK_DEBUG=True
FLASK_PORT=5000
SECRET_KEY=your-local-development-secret
MONGODB_URI=your_mongodb_atlas_connection_string
DATABASE_NAME=campusshield
```

Replace the MongoDB URI placeholder with the shared Atlas connection string.

**Important:**
- Use the same shared MongoDB Atlas cluster.
- Do not create another database or cluster for this project.
- Your public IP address must be added to MongoDB Atlas Network Access.
- Never upload `.env` to GitHub.

### Step 6: Create Demonstration Accounts

Run:

```powershell
python scripts/create_demo_users.py
```

This script creates the demonstration accounts in the shared MongoDB database.

If the accounts already exist, the script will report them as already present.

### Step 7: Start the Flask Application

Run:

```powershell
python app.py
```

Wait until the Flask server starts successfully.

### Step 8: Open the Application

Open your browser and visit:

http://127.0.0.1:5000

The CampusShield login page should appear.

Keep the terminal open while using the application.

To stop the server, press:

```text
Ctrl + C
```

## 6. Database Collections

CampusShield uses MongoDB Atlas with the database name `campusshield`.

The application uses the following collections:

| Collection | Purpose |
|---|---|
| users | Stores user account information |
| complaints | Stores complaints and investigation records |
| audit_logs | Stores application activity records |

## 7. Demonstration Accounts

The following accounts are created by running the demo-user script:

| Role | Email |
|---|---|
| Student | student@campusshield.edu |
| Case Officer | officer@campusshield.edu |
| Case Officer 2 | officer2@campusshield.edu |
| Auditor | auditor@campusshield.edu |
| System Administrator | admin@campusshield.edu |

Demo passwords are provided separately for testing. Do not publish them in the repository.

## 8. Troubleshooting

**MongoDB connection error**
- Check that the MongoDB URI in `.env` is correct.
- Confirm that your public IP is allowed in Atlas Network Access.
- Check your internet connection.

**Module not found error**

Run:

```powershell
python -m pip install -r requirements.txt
```

**Application not opening**
- Make sure the Flask server is running.
- Check that port 5000 is available.
- Visit `http://127.0.0.1:5000` again.

## 9. Development Notes

CampusShield is currently a local development project focusing on frontend functionality, Flask backend operations, MongoDB Atlas integration, and demonstration workflows.

Production-grade security mechanisms have not yet been implemented.

Therefore:
- Use dummy accounts and sample data only.
- Do not enter real student complaints or sensitive personal information.
- Do not deploy this development version publicly.

Security enhancements and production hardening are planned for a later development phase.

---

**CampusShield — A Centralized Platform for University Complaint and Incident Management.**