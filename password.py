import os
from usrRegLog import load_data, trigger_registration


def main():
    # Only the current Linux user should have access to new files.
    os.umask(0o077)
    try:
        data = load_data()
        if data["client"]:
            print("A user is already registered with this client.")
        else:
            print("No users are registered with this client.")
            choice = input("Do you want to register a new user (y/n)? ").strip().lower()
            if choice == "y":
                trigger_registration(data)
            elif choice == "n":
                print("Registration cancelled.")
            else:
                print("Invalid input.")
    except (KeyboardInterrupt, EOFError):
        print("\nClosing...")
    except (OSError, ValueError) as error:
        print("Registration stopped.", error)

    print("Exiting SecureDrop.")


if __name__ == "__main__":
    main()
