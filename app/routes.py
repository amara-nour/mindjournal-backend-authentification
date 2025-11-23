from flask import Blueprint, request, jsonify
from app import db, bcrypt
from app.models import User, Entry
from app.utils import decode_token, generate_token, token_required, validate_email, validate_password

main = Blueprint('main', __name__)


@main.route('/api/register', methods=['POST'])
def register():
    """Endpoint d'inscription"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'Aucune donnée fournie'}), 400
        
        email = data.get('email', '').strip().lower()
        password = data.get('password', '')
        password_confirm = data.get('password_confirm', '')
        
        # Validations
        if not email or not password:
            return jsonify({'error': 'Email et mot de passe requis'}), 400
        
        if not validate_email(email):
            return jsonify({'error': 'Format d\'email invalide'}), 400
        
        if password != password_confirm:
            return jsonify({'error': 'Les mots de passe ne correspondent pas'}), 400
        
        is_valid, message = validate_password(password)
        if not is_valid:
            return jsonify({'error': message}), 400
        
        # Vérifier si l'utilisateur existe
        if User.query.filter_by(email=email).first():
            return jsonify({'error': 'Cet email est déjà utilisé'}), 409
        
        # Créer l'utilisateur
        password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
        new_user = User(email=email, password_hash=password_hash)
        
        db.session.add(new_user)
        db.session.commit()
        
        # Générer les tokens
        access_token = generate_token(new_user.id, 'access')
        refresh_token = generate_token(new_user.id, 'refresh')
        
        return jsonify({
            'message': 'Inscription réussie',
            'user': new_user.to_dict(),
            'access_token': access_token,
            'refresh_token': refresh_token
        }), 201
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': f'Erreur serveur: {str(e)}'}), 500
    
@main.route('/api/login', methods=['POST'])
def login():
    """Endpoint de connexion"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'Aucune donnée fournie'}), 400
        
        email = data.get('email', '').strip().lower()
        password = data.get('password', '')
        
        if not email or not password:
            return jsonify({'error': 'Email et mot de passe requis'}), 400
        
        user = User.query.filter_by(email=email).first()
        
        if not user or not bcrypt.check_password_hash(user.password_hash, password):
            return jsonify({'error': 'Email ou mot de passe incorrect'}), 401
        
        if not user.is_active:
            return jsonify({'error': 'Compte désactivé'}), 403
        
        access_token = generate_token(user.id, 'access')
        refresh_token = generate_token(user.id, 'refresh')
        
        return jsonify({
            'message': 'Connexion réussie',
            'user': user.to_dict(),
            'access_token': access_token,
            'refresh_token': refresh_token
        }), 200
        
    except Exception as e:
        return jsonify({'error': f'Erreur serveur: {str(e)}'}), 500


@main.route('/api/refresh', methods=['POST'])
def refresh():
    """Renouveler le access token"""
    try:
        data = request.get_json()
        refresh_token = data.get('refresh_token')
        
        if not refresh_token:
            return jsonify({'error': 'Refresh token manquant'}), 400
        
        payload = decode_token(refresh_token)
        
        if not payload or payload.get('type') != 'refresh':
            return jsonify({'error': 'Refresh token invalide ou expiré'}), 401
        
        new_access_token = generate_token(payload['user_id'], 'access')
        
        return jsonify({'access_token': new_access_token}), 200
        
    except Exception as e:
        return jsonify({'error': f'Erreur serveur: {str(e)}'}), 500

@main.route('/api/profile', methods=['GET'])
@token_required
def profile(current_user):
    """Route protégée - Profil utilisateur"""
    return jsonify({'user': current_user.to_dict()}), 200



