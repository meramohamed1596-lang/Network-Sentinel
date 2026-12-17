import requests

session = requests.Session()

# Login as the existing admin user (id=1)
# We don't know the password, so let's check if we can reset it or use a known password
# Actually, let's just verify the template logic by checking the database and template directly

# Let's check what the template renders for the admin user by simulating the context
print("Checking template logic...")

# The first user (id=1) is admin
# The automation page should show controls for admin
# The settings page should show dropdown for admin

# Let's test with a simple request to see the HTML
# We need to login first. Since we don't know the password, let's create a test that directly checks the template rendering

# Actually, let's just verify the fix is correct by checking the template files
with open('templates/automation.html', 'r') as f:
    automation_template = f.read()
    
with open('templates/settings.html', 'r') as f:
    settings_template = f.read()

print("=== automation.html ===")
print("current_user.role == 'admin' check:", "current_user.role == 'admin'" in automation_template)
print("Automation controls are only available:", "Automation controls are only available" in automation_template)
print("Save Mode:", "Save Mode" in automation_template)

print("\n=== settings.html ===")
print("current_user.role == 'admin' check:", "current_user.role == 'admin'" in settings_template)
print("Automation settings can only be changed:", "Automation settings can only be changed" in settings_template)
print("Automation Mode dropdown:", 'name="automation_mode"' in settings_template)