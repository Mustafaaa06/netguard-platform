from database import engine, SessionLocal, Base
from models import User, Workspace, WorkspaceMember, Target
from auth import hash_password


def seed_database():
    # إنشاء كل الجداول الـ 8 في قاعدة البيانات
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        existing_admin = db.query(User).filter(User.email == "admin@netguard.io").first()
        if existing_admin:
            print("Database already seeded.")
            return

        admin = User(
            full_name="Admin",
            email="admin@netguard.io",
            password_hash=hash_password("Admin@123"),
            role="super_admin",
        )
        analyst = User(
            full_name="Security Analyst",
            email="analyst@netguard.io",
            password_hash=hash_password("Analyst@123"),
            role="analyst",
        )
        standard_user = User(
            full_name="Standard Viewer",
            email="user@netguard.io",
            password_hash=hash_password("User@123"),
            role="user",
        )

        db.add_all([admin, analyst, standard_user])
        db.commit()
        db.refresh(admin)
        db.refresh(analyst)
        db.refresh(standard_user)

        # 2. إنشاء Workspace افتراضية وربط الأعضاء بها
        workspace = Workspace(
            name="NetGuard Security Operations",
            description="Primary workspace for enterprise network reconnaissance and auditing.",
            owner_id=admin.id,
        )
        db.add(workspace)
        db.commit()
        db.refresh(workspace)

        memberships = [
            WorkspaceMember(user_id=admin.id, workspace_id=workspace.id, permission="owner"),
            WorkspaceMember(user_id=analyst.id, workspace_id=workspace.id, permission="analyst"),
            WorkspaceMember(user_id=standard_user.id, workspace_id=workspace.id, permission="viewer"),
        ]
        db.add_all(memberships)

        targets = [
            Target(
                workspace_id=workspace.id,
                domain_or_ip="github.com",
                label="GitHub Production",
                is_monitored=True,
                scan_interval_minutes=60,
            ),
            Target(
                workspace_id=workspace.id,
                domain_or_ip="example.com",
                label="Example Staging",
                is_monitored=False,
                scan_interval_minutes=120,
            ),
        ]
        db.add_all(targets)
        db.commit()

        print("Database tables created and seeded successfully!")
        print("-" * 50)
        print("Demo Credentials:")
        print("1. Super Admin : admin@netguard.io   / Admin@123")
        print("2. Analyst     : analyst@netguard.io / Analyst@123")
        print("3. User        : user@netguard.io    / User@123")
        print("-" * 50)
    finally:
        db.close()


if __name__ == "__main__":
    seed_database()