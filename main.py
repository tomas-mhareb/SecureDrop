from usrRegLog import trigger_registration, login, load_data
import sys
from contacts import add_contact
from network import Listener, list_contacts
from file_transfer import send_file, answer_transfer


def main():
    data = load_data()
    try:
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
                try:
                    listener = Listener(data, session)
                except OSError as err:
                    print(f"Could not start networking: {err}")
                    session.clear()
                    return
                print("Welcome to SecureDrop.")
                print('Type "help" for commands.')
                try:
                    while True:
                        # only the command word is lower-cased, never the file path
                        line = input("secure_drop> ").strip()
                        # a contact is sending a file: this line is the y/n answer
                        if listener.pending is not None:
                            answer_transfer(listener, line)
                            continue
                        parts = line.split(maxsplit=2)
                        command = parts[0].lower() if parts else ""
                        if command == "help":
                            print('"add" -> Add a new contact')
                            print('"list" -> List all online contacts')
                            print('"send" -> Transfer file to contact')
                            print('"exit" -> Exit SecureDrop')
                        elif command == "add":
                            add_contact(data, session)
                        elif command == "list":
                            list_contacts(data, session, listener)
                        elif command == "send":
                            if len(parts) != 3:
                                print('Usage: send <email> <file path>')
                            else:
                                send_file(data, session, listener, parts[1].lower(), parts[2])
                        elif command == "exit":
                            break
                        elif command:
                            print('Unknown command. Type "help" For Commands.')
                finally:
                    listener.stop()
                    session.clear()
    except (KeyboardInterrupt, EOFError):
        print("\nClosing...")
    print("Exiting SecureDrop.")
    sys.exit()

if __name__ == "__main__":
    main()
