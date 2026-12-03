const express = require('express');
const cors = require('cors');
const path = require('path');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Rota inicial redireciona para login
app.get('/', (req, res) => {
  res.redirect('/login.html');
});

// Cadastro de usuário
app.post('/api/cadastro', async (req, res) => {
  const { nome, email, senhaMestra, chaveSecreta } = req.body;
  if (!nome || !email || !senhaMestra || !chaveSecreta) {
    return res.status(400).json({ erro: 'Preencha todos os campos.' });
  }

  try {
    const senhaHash = await bcrypt.hash(senhaMestra, 10);
    const chaveHash = await bcrypt.hash(chaveSecreta, 10);

    const result = await pool.query(
      `INSERT INTO usuarios (nome, email, senha_mestra_hash, chave_secreta_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, nome, email`,
      [nome, email.toLowerCase(), senhaHash, chaveHash]
    );

    res.status(201).json({ usuario: result.rows[0] });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ erro: 'Este e-mail já está cadastrado.' });
    }
    console.error(err);
    res.status(500).json({ erro: 'Erro interno ao criar conta.' });
  }
});

// Login de usuário
app.post('/api/login', async (req, res) => {
  const { email, senhaMestra, chaveSecreta } = req.body;
  if (!email || !senhaMestra || !chaveSecreta) {
    return res.status(400).json({ erro: 'Preencha todos os campos.' });
  }

  try {
    const result = await pool.query(
      'SELECT * FROM usuarios WHERE email = $1',
      [email.toLowerCase()]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ erro: 'Credenciais inválidas.' });
    }

    const usuario = result.rows[0];
    const senhaOk = await bcrypt.compare(senhaMestra, usuario.senha_mestra_hash);
    const chaveOk = await bcrypt.compare(chaveSecreta, usuario.chave_secreta_hash);

    if (!senhaOk || !chaveOk) {
      return res.status(401).json({ erro: 'Senha mestra ou chave secreta incorreta.' });
    }

    res.json({
      usuario: {
        id: usuario.id,
        nome: usuario.nome,
        email: usuario.email
      }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro interno ao fazer login.' });
  }
});

// --- ROTAS DE SENHAS ---
app.get('/api/senhas', async (req, res) => {
  const { usuarioId } = req.query;
  if (!usuarioId) return res.status(400).json({ erro: 'usuarioId obrigatório.' });

  try {
    const result = await pool.query(
      'SELECT * FROM senhas WHERE usuario_id = $1 ORDER BY atualizado_em DESC',
      [usuarioId]
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao listar senhas.' });
  }
});

app.post('/api/senhas', async (req, res) => {
  const { usuarioId, titulo, login_conta, senha_criptografada, url_site, forca_senha } = req.body;
  try {
    const result = await pool.query(
      `INSERT INTO senhas (usuario_id, titulo, login_conta, senha_criptografada, url_site, forca_senha)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [usuarioId, titulo, login_conta, senha_criptografada, url_site || null, forca_senha || 'Forte']
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao salvar senha.' });
  }
});

app.delete('/api/senhas/:id', async (req, res) => {
  const { id } = req.params;
  const { usuarioId } = req.query;
  try {
    await pool.query('DELETE FROM senhas WHERE id = $1 AND usuario_id = $2', [id, usuarioId]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao excluir senha.' });
  }
});

// --- ROTAS DE NOTAS SEGURAS ---
app.get('/api/notas', async (req, res) => {
  const { usuarioId } = req.query;
  if (!usuarioId) return res.status(400).json({ erro: 'usuarioId obrigatório.' });

  try {
    const result = await pool.query(
      'SELECT * FROM notas_seguras WHERE usuario_id = $1 ORDER BY criado_em DESC',
      [usuarioId]
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao listar notas.' });
  }
});

app.post('/api/notas', async (req, res) => {
  const { usuarioId, titulo, conteudo_criptografado } = req.body;
  try {
    const result = await pool.query(
      `INSERT INTO notas_seguras (usuario_id, titulo, conteudo_criptografado)
       VALUES ($1, $2, $3) RETURNING *`,
      [usuarioId, titulo, conteudo_criptografado]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao salvar nota.' });
  }
});

app.delete('/api/notas/:id', async (req, res) => {
  const { id } = req.params;
  const { usuarioId } = req.query;
  try {
    await pool.query('DELETE FROM notas_seguras WHERE id = $1 AND usuario_id = $2', [id, usuarioId]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao excluir nota.' });
  }
});

app.listen(PORT, () => {
  console.log(`Servidor MeuCofre Seguro rodando na porta ${PORT}`);
});
