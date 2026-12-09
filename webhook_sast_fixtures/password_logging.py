"""SAST fixture for logging a generated dummy password."""

from uuid import uuid4


def demonstrate_password_logging() -> None:
    password = f"synthetic-{uuid4().hex}"
    print(f"Demo password: {password}")


if __name__ == "__main__":
    demonstrate_password_logging()
