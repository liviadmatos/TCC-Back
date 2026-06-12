from flask import Flask, request, jsonify
from supabase import create_client
import bcrypt
import os
from dotenv import load_dotenv

# Carregar variáveis de ambiente
load_dotenv()

# Inicializar Flask
app = Flask(__name__)

# Conectar Supabase
supabase = create_client(
    os.getenv("SUPABASE_URL"),
    os.getenv("SUPABASE_KEY")
)

# ==================== FUNÇÕES AUXILIARES ====================

def hash_senha(senha):
    """Gera hash da senha"""
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(senha.encode('utf-8'), salt).decode('utf-8')

def verificar_senha(senha, hash_armazenado):
    """Verifica se a senha corresponde ao hash"""
    return bcrypt.checkpw(senha.encode('utf-8'), hash_armazenado.encode('utf-8'))

# ==================== FUNÇÕES DE SERVIÇO ====================

def criar_usuario(nome, email, senha):
    """Cria um novo usuário com senha hash"""
    try:
        # Verificar se email já existe
        existe = supabase.table("usuarios").select("*").eq("email", email).execute()
       
        if existe.data:
            return {"erro": "Email já cadastrado"}, 400
       
        # Gerar hash da senha
        senha_hashed = hash_senha(senha)
       
        # Criar usuário com hash
        novo_usuario = supabase.table("usuarios").insert({
            "nome": nome,
            "email": email,
            "senha": senha_hashed
        }).execute()
       
        # Remover senha do retorno
        usuario_retorno = novo_usuario.data[0]
        usuario_retorno["senha"] = None
       
        return {"mensagem": "Usuário criado com sucesso", "usuario": usuario_retorno}, 201
   
    except Exception as e:
        return {"erro": str(e)}, 500

def login_usuario(email, senha):
    """Faz login verificando o hash da senha"""
    try:
        # Buscar usuário por email
        usuario = supabase.table("usuarios").select("*").eq("email", email).execute()
       
        if not usuario.data:
            return {"erro": "Email ou senha inválidos"}, 401
       
        user = usuario.data[0]
       
        # Verificar senha com hash
        if not verificar_senha(senha, user["senha"]):
            return {"erro": "Email ou senha inválidos"}, 401
       
        # Não retornar a senha!
        user["senha"] = None
       
        return {"mensagem": "Login realizado com sucesso", "usuario": user}, 200
   
    except Exception as e:
        return {"erro": str(e)}, 500

def buscar_usuario_por_id(usuario_id):
    """Busca um usuário pelo ID"""
    try:
        usuario = supabase.table("usuarios").select("*").eq("id", usuario_id).execute()
       
        if not usuario.data:
            return {"erro": "Usuário não encontrado"}, 404
       
        user = usuario.data[0]
        user["senha"] = None
       
        return {"usuario": user}, 200
   
    except Exception as e:
        return {"erro": str(e)}, 500

def listar_usuarios():
    """Lista todos os usuários (apenas para admin)"""
    try:
        usuarios = supabase.table("usuarios").select("id, nome, email, criado_em").execute()
       
        for user in usuarios.data:
            user["senha"] = None
       
        return {"usuarios": usuarios.data}, 200
   
    except Exception as e:
        return {"erro": str(e)}, 500

# ==================== ROTAS ====================

@app.route('/registrar', methods=['POST'])
def registrar():
    """Rota para criar novo usuário"""
    dados = request.get_json()
   
    # Validar campos obrigatórios
    campos_obrigatorios = ['nome', 'email', 'senha']
   
    for campo in campos_obrigatorios:
        if campo not in dados:
            return jsonify({"erro": f"Campo '{campo}' é obrigatório"}), 400
   
    # Chamar service
    resultado, status = criar_usuario(
        nome=dados['nome'],
        email=dados['email'],
        senha=dados['senha']
    )
   
    return jsonify(resultado), status

@app.route('/login', methods=['POST'])
def login():
    """Rota para fazer login"""
    dados = request.get_json()
   
    # Validar campos obrigatórios
    if not dados.get('email'):
        return jsonify({"erro": "Email é obrigatório"}), 400
   
    if not dados.get('senha'):
        return jsonify({"erro": "Senha é obrigatória"}), 400
   
    # Chamar service
    resultado, status = login_usuario(
        email=dados['email'],
        senha=dados['senha']
    )
   
    return jsonify(resultado), status

@app.route('/usuario/<int:usuario_id>', methods=['GET'])
def obter_usuario(usuario_id):
    """Rota para buscar usuário por ID"""
    resultado, status = buscar_usuario_por_id(usuario_id)
    return jsonify(resultado), status

@app.route('/usuarios', methods=['GET'])
def obter_usuarios():
    """Rota para listar todos os usuários"""
    resultado, status = listar_usuarios()
    return jsonify(resultado), status

@app.route('/ping', methods=['GET'])
def ping():
    """Rota de teste"""
    return jsonify({"mensagem": "API está funcionando!"}), 200

# ==================== INICIALIZAÇÃO ====================

if __name__ == '__main__':
    app.run(debug=True, port=5001)