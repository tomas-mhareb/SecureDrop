from usrRegLog import trigger_registration, login, load_data
import sys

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
        if login(data):
            print("Welcome to SecureDrop.")
            print('Type "help" for commands.')

            while True:
                command = input("secure_drop> ").strip().lower()

                if command == "help":
                    print('"help" -> Show available commands')
                    print('"exit" -> Exit SecureDrop')
                elif command == "exit":
                    break
                elif command:
                    print('Unknown command. Type "help" for commands.')

    print("Exiting SecureDrop.")
    sys.exit()

if __name__ == "__main__":
    main()