from usrRegLog import trigger_registration, login, load_data
import sys
from contacts import add_contact

def main():
    data = load_data()
    if not data.get("client"):
        print("No users are registered with this client.")
        choice = input(
            "Do you want to register a new user (y/n)? ").strip().lower()
        if choice == "y":
            trigger_registration(data)
        elif choice == "n":
            print("Registration cancelled.")
        else:
            print("Invalid input.")
    else:
        session = login(data)
        if session:
            print("Welcome to SecureDrop.")
            print('Type "help" for commands.')

            try:
                while True:
                    command = input("secure_drop> ").strip().lower()
                    if command == "help":
                        print('"add" -> Add a new contact')
                        print('"list" -> List all online contacts')
                        print('"send" -> Transfer file to contact')
                        print('"exit" -> Exit SecureDrop')
                    elif command == "add":
                        add_contact(data, session)
                    elif command == "list":
                        print("Milestone 4")
                    elif command == "send":
                        print("Milestone 5")
                    elif command == "exit":
                        break
                    elif command:
                        print('Unknown command. Type "help" For Commands.')
            except (EOFError, KeyboardInterrupt):
                print()
            finally:
                session.clear()

    print("Exiting SecureDrop.")
    sys.exit()

if __name__ == "__main__":
    main()