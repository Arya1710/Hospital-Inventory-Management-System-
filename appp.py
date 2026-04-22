from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import sqlite3
import bcrypt
import os

app = Flask(__name__, static_folder='.')
CORS(app)

DATABASE = 'HIMS.db'

# 🔧 Initialize DB (only once)
def init_db():
    if not os.path.exists(DATABASE):
        with sqlite3.connect(DATABASE) as conn:
            cur = conn.cursor()
            cur.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    name TEXT,
                    email TEXT UNIQUE,
                    password BLOB,
                    experience INTEGER,
                    securityQuestion TEXT,
                    securityAnswer TEXT
                )
            ''')
            cur.execute('''
                CREATE TABLE IF NOT EXISTS inventory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT,
                    code TEXT,
                    category TEXT,
                    currentStock INTEGER,
                    minStock INTEGER,
                    unit TEXT,
                    location TEXT,
                    expiryDate TEXT,
                    description TEXT
                )
            ''')
            conn.commit()

# 🔌 Get DB connection
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

# 📄 Serve HTML
@app.route('/')
def serve_home():
    return send_from_directory('.', 'HMS Main.html')

@app.route('/<path:filename>')
def serve_file(filename):
    return send_from_directory('.', filename)

# 👤 Register
@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    required = ['username', 'name', 'email', 'password', 'experience', 'securityQuestion', 'securityAnswer']
    if any(field not in data for field in required):
        return jsonify({'message': 'Missing fields in request'}), 400

    try:
        hashed_pw = bcrypt.hashpw(data['password'].encode(), bcrypt.gensalt())
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)', (
                data['username'], data['name'], data['email'], hashed_pw,
                int(data['experience']), data['securityQuestion'], data['securityAnswer'].strip().lower()
            ))
            conn.commit()
        return jsonify({'message': 'Account created successfully!'}), 201
    except sqlite3.IntegrityError as e:
        return jsonify({'message': str(e)}), 400

# 🔐 Login
@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute('SELECT * FROM users WHERE username = ?', (data['username'],))
        user = cur.fetchone()
        if user and bcrypt.checkpw(data['password'].encode(), user['password']):
            # Determine if the logged-in user is an admin
            # For simplicity, 'admin' username is considered admin.
            # In a real application, you'd have a 'role' column in the users table.
            is_admin = user['username'] == 'admin'
            return jsonify({
                'message': 'Login successful!',
                'user': {'username': user['username'], 'name': user['name'], 'is_admin': is_admin}
            }), 200
        return jsonify({'message': 'Invalid username or password'}), 401

# 📧 Verify Email for Reset
@app.route('/api/verify_email', methods=['POST'])
def verify_email():
    data = request.json
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute('SELECT securityQuestion FROM users WHERE email = ?', (data['email'],))
        user = cur.fetchone()
        if user:
            return jsonify({'securityQuestion': user['securityQuestion']}), 200
        return jsonify({'message': 'Email not found'}), 404

# 🔁 Reset Password
@app.route('/api/reset_password', methods=['POST'])
def reset_password():
    data = request.json
    email = data['email'].strip()
    security_answer = data['securityAnswer'].strip().lower()
    new_password = data['newPassword']

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute('SELECT * FROM users WHERE email = ?', (email,))
        user = cur.fetchone()
        if user and user['securityAnswer'].strip().lower() == security_answer:
            new_pw = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())
            cur.execute('UPDATE users SET password = ? WHERE email = ?', (new_pw, email))
            conn.commit()
            return jsonify({'message': 'Password reset successfully!'}), 200
        return jsonify({'message': 'Incorrect security answer or email'}), 400

# Helper function to check if the user is an admin
def is_admin_user(username):
    return username == 'admin'

# 📦 Get All Inventory
@app.route('/api/inventory', methods=['GET'])
def get_inventory():
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute('SELECT * FROM inventory')
        items = cur.fetchall()
        return jsonify([dict(item) for item in items]), 200

# ➕ Add Inventory
@app.route('/api/inventory', methods=['POST'])
def add_inventory():
    data = request.json
    username = request.headers.get('X-Username') # Get username from header

    if not username:
        return jsonify({'message': 'Unauthorized: Username not provided'}), 401

    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('''
                INSERT INTO inventory (name, code, category, currentStock, minStock, unit, location, expiryDate, description)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                data['name'], data['code'], data['category'],
                data['currentStock'], data['minStock'], data['unit'],
                data['location'], data.get('expiryDate'), data.get('description')
            ))
            conn.commit()
            item_id = cur.lastrowid
            cur.execute('SELECT * FROM inventory WHERE id = ?', (item_id,))
            new_item = cur.fetchone()
            return jsonify({'message': 'Item added!', 'item': dict(new_item)}), 201
    except Exception as e:
        return jsonify({'message': f'Error adding item: {str(e)}'}), 500

# ✏️ Update Inventory
@app.route('/api/inventory/<int:item_id>', methods=['PUT'])
def update_inventory(item_id):
    data = request.json
    username = request.headers.get('X-Username')

    if not username or not is_admin_user(username):
        return jsonify({'message': 'Forbidden: Only admin users can update items'}), 403

    keys = list(data.keys())
    values = [data[k] for k in keys] + [item_id]
    update_clause = ', '.join([f'{k} = ?' for k in keys])
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute(f'UPDATE inventory SET {update_clause} WHERE id = ?', values)
            conn.commit()
            if cur.rowcount:
                cur.execute('SELECT * FROM inventory WHERE id = ?', (item_id,))
                item = cur.fetchone()
                return jsonify({'message': 'Item updated!', 'item': dict(item)}), 200
            return jsonify({'message': 'Item not found'}), 404
    except Exception as e:
        return jsonify({'message': f'Error updating item: {str(e)}'}), 500

# ❌ Delete Inventory
@app.route('/api/inventory/<int:item_id>', methods=['DELETE'])
def delete_inventory(item_id):
    username = request.headers.get('X-Username')

    if not username or not is_admin_user(username):
        return jsonify({'message': 'Forbidden: Only admin users can delete items'}), 403

    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('DELETE FROM inventory WHERE id = ?', (item_id,))
            conn.commit()
            if cur.rowcount:
                return jsonify({'message': 'Item deleted'}), 200
            return jsonify({'message': 'Item not found'}), 404
    except Exception as e:
        return jsonify({'message': f'Error deleting item: {str(e)}'}), 500

# ▶️ Run the server
if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
