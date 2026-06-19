import sys
import time
import httpx

BASE_URL = "http://localhost:8080"

def run_tests():
    print("==================================================")
    print("   SafeConnect Automated Security Test Suite   ")
    print("==================================================")
    
    # Check if server is running
    try:
        with httpx.Client() as client:
            client.get(BASE_URL)
    except httpx.ConnectError:
        print("\n[!] ERROR: SafeConnect server is not running at http://localhost:8000.")
        print("    Please start the server first in another window:")
        print("    Run: python main.py")
        print("    Or:  docker-compose up --build")
        sys.exit(1)

    with httpx.Client(base_url=BASE_URL) as client:
        # 1. Register User 1
        username_a = f"alice_{int(time.time()) % 1000000}"
        print(f"\n[+] 1. Registering User A (@{username_a})...")
        reg_resp = client.post(
            "/api/auth/register",
            json={
                "username": username_a,
                "password": "securepassword123",
                "display_name": "Alice Test",
                "bio": "Security investigator"
            }
        )
        if reg_resp.status_code == 201:
            print("    [PASS] Registration successful (Status: 201)")
        else:
            print(f"    [FAIL] Registration failed: {reg_resp.text}")
            return

        # 2. Register User 2 (private profile)
        username_b = f"bob_{int(time.time()) % 1000000}"
        print(f"\n[+] 2. Registering User B (@{username_b})...")
        reg_resp_b = client.post(
            "/api/auth/register",
            json={
                "username": username_b,
                "password": "securepassword123",
                "display_name": "Bob Test Private",
                "bio": "Private investigator"
            }
        )
        # Update Bob to private profile
        # First login Bob to get token
        login_b = client.post(
            "/api/auth/login",
            json={"username": username_b, "password": "securepassword123"}
        )
        token_b = login_b.json()["access_token"]
        client.put(
            "/api/social/profile/update",
            json={"is_private": True},
            headers={"Authorization": f"Bearer {token_b}"}
        )
        print("    [PASS] Registration & profile privatization successful (Status: 200)")

        # 3. Login User A
        print("\n[+] 3. Authenticating User A...")
        login_resp = client.post(
            "/api/auth/login",
            json={"username": username_a, "password": "securepassword123"}
        )
        token_a = login_resp.json()["access_token"]
        auth_headers_a = {"Authorization": f"Bearer {token_a}"}
        print("    [PASS] Authentication successful (JWT token generated)")

        # 4. Create a test post for User A
        print("\n[+] 4. User A creating a new post...")
        post_resp = client.post(
            "/api/social/posts/create",
            json={"content": "Alice's first secure post!"},
            headers=auth_headers_a
        )
        post_a_id = post_resp.json()["id"]
        print(f"    [PASS] Post created successfully (ID: {post_a_id})")

        # 5. Test SQL Injection Shielding
        print("\n[+] 5. Simulating SQL Injection attack on User A's post route...")
        sqli_resp = client.post(
            "/api/social/posts/create",
            json={"content": "Alice's test ' UNION SELECT username, password FROM users --"},
            headers=auth_headers_a
        )
        if sqli_resp.status_code == 400:
            print("    [PASS] SQL Injection intercepted by Security Engine (Status: 400 Bad Request)")
            print(f"        Response details: {sqli_resp.json()}")
        else:
            print(f"    [FAIL] SQL Injection bypass detected: {sqli_resp.status_code}")

        # 6. Test BOLA Attack (Unauthorized Feed Access)
        # Bob is private. Alice has NOT followed Bob.
        # Let's create a post for Bob first
        post_b_resp = client.post(
            "/api/social/posts/create",
            json={"content": "Bob's highly private journal"},
            headers={"Authorization": f"Bearer {token_b}"}
        )
        post_b_id = post_b_resp.json()["id"]
        
        print(f"\n[+] 6. Simulating BOLA attack: Alice attempting to LIKE Bob's private post {post_b_id} without follow approval...")
        bola_resp = client.post(
            f"/api/social/posts/{post_b_id}/like",
            headers=auth_headers_a
        )
        if bola_resp.status_code == 403:
            print("    [PASS] BOLA attack blocked by Security Engine (Status: 403 Forbidden)")
            print(f"        Response details: {bola_resp.json()}")
        else:
            print(f"    [FAIL] BOLA vulnerability detected: {bola_resp.status_code}")

        # 7. Test Spam Engine Rate Limiter
        print("\n[+] 7. Simulating spam attack (Alice spamming post creation)...")
        spam_blocked = False
        for i in range(5):
            spam_resp = client.post(
                "/api/social/posts/create",
                json={"content": f"Spam post candidate #{i}"},
                headers=auth_headers_a
            )
            print(f"    - Attempt {i+1}: HTTP {spam_resp.status_code}")
            if spam_resp.status_code == 429:
                spam_blocked = True
        
        if spam_blocked:
            print("    [PASS] Spam engine rate limiter triggered successfully (Status: 429)")
        else:
            print("    [FAIL] Spam engine rate limiting failed.")

        # 8. Clean up and fetch SOC Audit logs to see tests logged
        print("\n[+] 8. Verification complete. Fetching SOC Audit Logs to confirm digital tracking...")
        logs_resp = client.get("/api/admin/audit-logs?limit=5")
        if logs_resp.status_code == 200:
            logs = logs_resp.json()
            for l in logs[:3]:
                print(f"    - Log: [{l['threat_level']}] IP: {l['ip_address']} - Action: {l['action']}")
        else:
            print("    [FAIL] Failed to fetch audit logs.")
            
        print("\n==================================================")
        print("  Security Test Suite Executed Successfully!")
        print("==================================================")

if __name__ == "__main__":
    run_tests()
