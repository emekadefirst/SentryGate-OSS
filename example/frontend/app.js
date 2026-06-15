const API_BASE_URL = 'http://localhost:8000';

// DOM Elements
const userForm = document.getElementById('user-form');
const userIdInput = document.getElementById('user-id');
const firstNameInput = document.getElementById('firstName');
const lastNameInput = document.getElementById('lastName');
const emailInput = document.getElementById('email');
const formTitle = document.getElementById('form-title');
const submitBtn = document.getElementById('submit-btn');
const cancelBtn = document.getElementById('cancel-btn');
const usersList = document.getElementById('users-list');
const statusBadge = document.getElementById('connection-status');

// Init
document.addEventListener('DOMContentLoaded', () => {
    checkHealth();
    fetchUsers();
    
    userForm.addEventListener('submit', handleFormSubmit);
    cancelBtn.addEventListener('click', resetForm);
});

// Check API health status
async function checkHealth() {
    try {
        const response = await fetch(`${API_BASE_URL}/`);
        if (response.ok) {
            statusBadge.textContent = 'Connected to Server';
            statusBadge.className = 'status-badge connected';
        } else {
            throw new Error();
        }
    } catch (error) {
        statusBadge.textContent = 'Server Offline';
        statusBadge.className = 'status-badge offline';
    }
}

// Read: Fetch and display all users
async function fetchUsers() {
    try {
        const response = await fetch(`${API_BASE_URL}/v1/users`);
        const users = await response.json();
        
        usersList.innerHTML = '';
        
        if (users.length === 0) {
            usersList.innerHTML = `<tr><td colspan="5" class="text-center">No users found. Create one above!</td></tr>`;
            return;
        }

        users.forEach(user => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${escapeHtml(user.firstName)}</td>
                <td>${escapeHtml(user.lastName)}</td>
                <td>${escapeHtml(user.email)}</td>
                <td class="uuid-text">${user.id}</td>
                <td>
                    <button class="btn-sm btn-edit" onclick="setupEdit('${user.id}', '${escapeHtml(user.firstName)}', '${escapeHtml(user.lastName)}', '${escapeHtml(user.email)}')">Edit</button>
                    <button class="btn-sm btn-delete" onclick="deleteUser('${user.id}')">Delete</button>
                </td>
            `;
            usersList.appendChild(tr);
        });
    } catch (error) {
        console.error('Error fetching users:', error);
        usersList.innerHTML = `<tr><td colspan="5" class="text-center error-text">Failed to fetch users from server.</td></tr>`;
    }
}

// Create & Update handler
async function handleFormSubmit(e) {
    e.preventDefault();

    const userId = userIdInput.value;
    const userData = {
        firstName: firstNameInput.value.trim(),
        lastName: lastNameInput.value.trim(),
        email: emailInput.value.trim()
    };

    const isEdit = userId !== '';
    const url = isEdit ? `${API_BASE_URL}/v1/users/${userId}` : `${API_BASE_URL}/v1/users`;
    const method = isEdit ? 'PUT' : 'POST';

    try {
        const response = await fetch(url, {
            method: method,
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(userData)
        });

        if (!response.ok) {
            const errData = await response.json();
            throw new Error(errData.detail || 'Something went wrong');
        }

        resetForm();
        fetchUsers();
    } catch (error) {
        alert(`Error: ${error.message}`);
    }
}

// Delete handler
async function deleteUser(id) {
    if (!confirm('Are you sure you want to delete this user?')) return;

    try {
        const response = await fetch(`${API_BASE_URL}/v1/users/${id}`, {
            method: 'DELETE'
        });

        if (response.status === 204 || response.ok) {
            fetchUsers();
            // If deleting the user currently being edited, reset the form
            if (userIdInput.value === id) resetForm();
        } else {
            throw new Error('Failed to delete user');
        }
    } catch (error) {
        alert(error.message);
    }
}

// Populate form for editing
function setupEdit(id, firstName, lastName, email) {
    userIdInput.value = id;
    firstNameInput.value = firstName;
    lastNameInput.value = lastName;
    emailInput.value = email;

    formTitle.textContent = 'Update User';
    submitBtn.textContent = 'Save Changes';
    cancelBtn.style.display = 'inline-block';
    
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// Reset form to normal state
function resetForm() {
    userForm.reset();
    userIdInput.value = '';
    formTitle.textContent = 'Create New User';
    submitBtn.textContent = 'Create User';
    cancelBtn.style.display = 'none';
}

// Simple XSS protection utility
function escapeHtml(str) {
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
}