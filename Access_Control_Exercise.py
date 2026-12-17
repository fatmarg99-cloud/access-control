# Exercise 01 - Part A: DAC
# Discretionary Access Control

# 1. Create users
users = ["Alice", "Bob", "Charlie"]

# 2. Create a resource and assign Alice as its owner
resources = {
    "grades.txt": {
        "owner": "Alice",
        "permissions": {}
    }
}


# 3. Function to grant access
def grant_access(owner, resource, user, permission):

    # Check if the resource exists
    if resource not in resources:
        print("Resource does not exist!")
        return False

    # Check if the owner is correct
    if resources[resource]["owner"] != owner:
        print("Access denied: Only the owner can grant permissions.")
        return False

    # Check if the user exists
    if user not in users:
        print("User does not exist!")
        return False

    # Check if permission is valid
    if permission not in ["read", "write"]:
        print("Invalid permission!")
        return False

    # Grant permission to the user
    resources[resource]["permissions"].setdefault(user, [])

    if permission not in resources[resource]["permissions"][user]:
        resources[resource]["permissions"][user].append(permission)

    print(owner, "granted", permission, "permission to", user)
    return True


# 4. Function to check access
def check_dac_access(user, resource, permission):

    # Check if resource exists
    if resource not in resources:
        return False

    # Check if user exists
    if user not in users:
        return False

    # Owner always has full access
    if resources[resource]["owner"] == user:
        return True

    # Check user's permissions
    user_permissions = resources[resource]["permissions"].get(user, [])

    return permission in user_permissions


# 5. Test access before and after granting permission

print("===== BEFORE GRANTING PERMISSION =====")

print("Can Bob read grades.txt?",
      check_dac_access("Bob", "grades.txt", "read"))

print("Can Charlie write grades.txt?",
      check_dac_access("Charlie", "grades.txt", "write"))


print("\n===== GRANTING PERMISSION =====")

grant_access("Alice", "grades.txt", "Bob", "read")

grant_access("Alice", "grades.txt", "Charlie", "write")


print("\n===== AFTER GRANTING PERMISSION =====")

print("Can Bob read grades.txt?",
      check_dac_access("Bob", "grades.txt", "read"))

print("Can Bob write grades.txt?",
      check_dac_access("Bob", "grades.txt", "write"))

print("Can Charlie write grades.txt?",
      check_dac_access("Charlie", "grades.txt", "write"))

print("Can Alice read grades.txt?",
      check_dac_access("Alice", "grades.txt", "read"))

# Exercise 01 - Part B: Role-Based Access Control (RBAC)


# 1. Define users and assign roles

users = {
    "Alice": "Student",
    "Bob": "Teacher",
    "Charlie": "Administrator"
}


# 2. Define roles and their permissions

roles = {

    "Student": [
        "view_courses",
        "submit_assignment"
    ],

    "Teacher": [
        "view_courses",
        "view_grades",
        "edit_grades"
    ],

    "Administrator": [
        "view_courses",
        "submit_assignment",
        "view_grades",
        "edit_grades",
        "manage_users"
    ]
}


# 3. Implement check_rbac_access()

def check_rbac_access(user, permission):

    # Check if the user exists
    if user not in users:
        return False

    # Get the role assigned to the user
    user_role = users[user]

    # Get permissions associated with the role
    user_permissions = roles[user_role]

    # Check if the requested permission is available
    return permission in user_permissions



# 4. TESTING

print("========== RBAC ACCESS CONTROL ==========")


# Test 1: Student tries to edit grades

print("\n--- STUDENT ACCESS TEST ---")

print("Can Alice view courses?",
      check_rbac_access("Alice", "view_courses"))

print("Can Alice submit assignment?",
      check_rbac_access("Alice", "submit_assignment"))

print("Can Alice edit grades?",
      check_rbac_access("Alice", "edit_grades"))


# Test 2: Teacher tries to view grades

print("\n--- TEACHER ACCESS TEST ---")

print("Can Bob view courses?",
      check_rbac_access("Bob", "view_courses"))

print("Can Bob view grades?",
      check_rbac_access("Bob", "view_grades"))

print("Can Bob edit grades?",
      check_rbac_access("Bob", "edit_grades"))


# Test 3: Administrator access

print("\n--- ADMINISTRATOR ACCESS TEST ---")

print("Can Charlie manage users?",
      check_rbac_access("Charlie", "manage_users"))

print("Can Charlie edit grades?",
      check_rbac_access("Charlie", "edit_grades"))


# Test 4: Unknown user

print("\n--- UNKNOWN USER TEST ---")

print("Can David view grades?",
      check_rbac_access("David", "view_grades"))



# Exercise 01 - Part C: MAC and ABAC

# 1. Define users and their attributes

users = {
    "Alice": {
        "role": "Student",
        "department": "Computer Science",
        "clearance": 1
    },

    "Bob": {
        "role": "Teacher",
        "department": "Computer Science",
        "clearance": 2
    },

    "Charlie": {
        "role": "Administrator",
        "department": "Administration",
        "clearance": 3
    }
}


# 2. Define resources and security labels

resources = {
    "courses.txt": "Public",
    "grades.txt": "Confidential",
    "examination.txt": "Restricted"
}


# Security levels
security_levels = {
    "Public": 1,
    "Confidential": 2,
    "Restricted": 3
}


# 3. Implement MAC access control

def check_mac_access(user, resource):

    if user not in users or resource not in resources:
        return False

    user_clearance = users[user]["clearance"]

    resource_level = security_levels[resources[resource]]

    return user_clearance >= resource_level


# 4. Implement ABAC access control

def check_abac_access(user, resource, access_time):

    if user not in users or resource not in resources:
        return False

    user_attributes = users[user]

    # Examination document policy
    if resource == "examination.txt":

        return (
            user_attributes["role"] == "Teacher"
            and user_attributes["department"] == "Computer Science"
            and 8 <= access_time <= 17
        )

    return False


# 5. RBAC function for comparison

role_permissions = {
    "Student": ["courses.txt"],
    "Teacher": ["courses.txt", "examination.txt"],
    "Administrator": ["courses.txt", "grades.txt"]
}


def check_rbac_access(user, resource):

    if user not in users:
        return False

    role = users[user]["role"]

    return resource in role_permissions.get(role, [])


# 6. TESTING MAC


print("========== MAC ACCESS CONTROL ==========")

print("Can Alice access courses.txt?",
      check_mac_access("Alice", "courses.txt"))

print("Can Alice access grades.txt?",
      check_mac_access("Alice", "grades.txt"))

print("Can Bob access examination.txt?",
      check_mac_access("Bob", "examination.txt"))

print("Can Charlie access examination.txt?",
      check_mac_access("Charlie", "examination.txt"))


# 7. TESTING ABAC


print("\n========== ABAC ACCESS CONTROL ==========")

print("Can Bob access examination.txt at 10?",
      check_abac_access("Bob", "examination.txt", 10))

print("Can Bob access examination.txt at 20?",
      check_abac_access("Bob", "examination.txt", 20))

print("Can Alice access examination.txt at 10?",
      check_abac_access("Alice", "examination.txt", 10))

print("Can Charlie access examination.txt at 10?",
      check_abac_access("Charlie", "examination.txt", 10))



# 8. COMPARISON BETWEEN RBAC AND ABAC


print("\n========== RBAC VS ABAC ==========")

# Test case 1
user = "Bob"
resource = "examination.txt"
access_time = 10

print("\nTest 1: Bob at 10:00")

print("RBAC:",
      check_rbac_access(user, resource))

print("ABAC:",
      check_abac_access(user, resource, access_time))


# Test case 2
user = "Bob"
resource = "examination.txt"
access_time = 20

print("\nTest 2: Bob at 20:00")

print("RBAC:",
      check_rbac_access(user, resource))

print("ABAC:",
      check_abac_access(user, resource, access_time))