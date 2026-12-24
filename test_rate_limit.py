from app.auth import UserStore, AuthError

store = UserStore("rate_test.db")

for i in range(1, 22):
    username = f"testuser{i}"

    try:
        store.login(
            username,
            "WrongPassword123!",
            source="lab-client"
        )
        print(f"Attempt {i}: SUCCESS")

    except AuthError as error:
        print(f"Attempt {i}: {error}")

store.close()
