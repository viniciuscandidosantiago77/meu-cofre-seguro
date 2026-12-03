const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 10000;

const JWT_SECRET = process.env.JWT_SECRET || 'troque-este-segredo-em-producao';
const VAULT_KEY_RAW = process.env.VAULT_ENCRYPTION_KEY || 'chave-padrao-desenvolvimento-32b!';
const VAULT_KEY = crypto.createHash('sha256').update(VAULT_KEY_RAW).digest();

if (!process.env.DATABASE_URL) {
    console.warn('AVISO: DATABASE_URL não está definida nas variáveis de ambiente.');
}

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.static(__dirname));

// --- Criptografia AES-256-GCM ---
function encryptText(plainText) {
    if (plainText === undefined || plainText === null) return '';
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', VAULT_KEY, iv);
    const encrypted = Buffer.concat([cipher.update(String(plainText), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptText(payload) {
    if (!payload || typeof payload !== 'string' || !payload.includes(':')) {
        return payload || '';
    }
    try {
        const [ivHex, tagHex, dataHex] = payload.split(':');
        const iv = Buffer.from(ivHex, 'hex');
        const tag = Buffer.from(tagHex, 'hex');
        const encrypted = Buffer.from(dataHex, 'hex');
        const decipher = crypto.createDecipheriv('aes-256-gcm', VAULT_KEY, iv);
        decipher.setAuthTag(tag);
        return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
    } catch {
        return '';
    }
}

function calcularForcaSenha(senha = '') {
    let score = 0;
    if (senha.length >= 8) score++;
    if (senha.length >= 12) score++;
    if (/[A-Z]/.test(senha) && /[a-z]/.test(senha)) score++;
    if (/[0-9]/.test(senha) && /[^A-Za-z0-9]/.test(senha)) score++;
    if (score <= 1) return 'Fraca';
    if (score <= 3) return 'Media';
    return 'Forte';
}

// --- Middleware de Autenticação ---
function authMiddleware(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (!token) {
        return res.status(401).json({ error: 'Não autenticado.' });
    }
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch {
        return res.status(401).json({ error: 'Sessão inválida ou expirada.' });
    }
}

// --- Rotas de Autenticação ---
app.post('/api/auth/cadastro', async (req, res) => {
    try {
        const { nome, email, senha_mestra, chave_secreta } = req.body;
        if (!email || !senha_mestra || !chave_secreta) {
            return res.status(400).json({ error: 'Preencha email, senha mestra e chave secreta.' });
        }
        if (senha_mestra.length < 12) {
            return res.status(400).json({ error: 'A senha mestra deve ter pelo menos 12 caracteres.' });
        }

        const existente = await pool.query('SELECT id FROM usuarios WHERE email = $1', [email.trim().toLowerCase()]);
        if (existente.rows.length > 0) {
            return res.status(409).json({ error: 'Este email já possui um cofre cadastrado.' });
        }

        const senhaMestraHash = await bcrypt.hash(senha_mestra, 10);
        const chaveSecretaHash = await bcrypt.hash(chave_secreta, 10);

        const result = await pool.query(
            `INSERT INTO usuarios (nome, email, senha_mestra_hash, chave_secreta_hash)
             VALUES ($1, $2, $3, $4)
             RETURNING id, nome, email, criado_em`,
            [(nome || 'Usuário').trim(), email.trim().toLowerCase(), senhaMestraHash, chaveSecretaHash]
        );

        const user = result.rows[0];
        const token = jwt.sign({ id: user.id, email: user.email, nome: user.nome }, JWT_SECRET, { expiresIn: '7d' });
        res.status(201).json({ user, token });
    } catch (err) {
        console.error('Erro em /api/auth/cadastro:', err);
        res.status(500).json({ error: 'Erro interno ao criar conta.' });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, senha_mestra, chave_secreta } = req.body;
        if (!senha_mestra || !chave_secreta) {
            return res.status(400).json({ error: 'Informe a senha mestra e a chave secreta.' });
        }

        let userRow;
        if (email) {
            const r = await pool.query('SELECT * FROM usuarios WHERE email = $1', [email.trim().toLowerCase()]);
            userRow = r.rows[0];
        } else {
            const allUsers = await pool.query('SELECT * FROM usuarios');
            for (const u of allUsers.rows) {
                const okChave = await bcrypt.compare(chave_secreta, u.chave_secreta_hash);
                if (okChave) {
                    userRow = u;
                    break;
                }
            }
        }

        if (!userRow) {
            return res.status(401).json({ error: 'Credenciais inválidas.' });
        }

        const senhaOk = await bcrypt.compare(senha_mestra, userRow.senha_mestra_hash);
        const chaveOk = await bcrypt.compare(chave_secreta, userRow.chave_secreta_hash);

        if (!senhaOk || !chaveOk) {
            return res.status(401).json({ error: 'Senha mestra ou chave secreta incorreta.' });
        }

        const user = { id: userRow.id, nome: userRow.nome, email: userRow.email };
        const token = jwt.sign(user, JWT_SECRET, { expiresIn: '7d' });
        res.json({ user, token });
    } catch (err) {
        console.error('Erro em /api/auth/login:', err);
        res.status(500).json({ error: 'Erro interno ao destrancar cofre.' });
    }
});

// --- SENHAS ---
app.get('/api/senhas', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM senhas WHERE usuario_id = $1 ORDER BY id DESC',
            [req.user.id]
        );
        const rows = result.rows.map(r => ({
            id: r.id,
            titulo: r.titulo,
            login: r.login_conta,
            senha: decryptText(r.senha_criptografada),
            url: r.url_site || '',
            forca_senha: r.forca_senha,
            atualizado_em: r.atualizado_em
        }));
        res.json(rows);
    } catch (err) {
        console.error('Erro GET /api/senhas:', err);
        res.status(500).json({ error: 'Erro ao buscar senhas.' });
    }
});

app.post('/api/senhas', authMiddleware, async (req, res) => {
    try {
        const { titulo, login, senha, url } = req.body;
        const forca = calcularForcaSenha(senha);
        const result = await pool.query(
            `INSERT INTO senhas (usuario_id, titulo, login_conta, senha_criptografada, url_site, forca_senha)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [req.user.id, titulo, login, encryptText(senha), url || '', forca]
        );
        const r = result.rows[0];
        res.status(201).json({
            id: r.id,
            titulo: r.titulo,
            login: r.login_conta,
            senha: decryptText(r.senha_criptografada),
            url: r.url_site || '',
            forca_senha: r.forca_senha
        });
    } catch (err) {
        console.error('Erro POST /api/senhas:', err);
        res.status(500).json({ error: 'Erro ao salvar senha.' });
    }
});

app.put('/api/senhas/:id', authMiddleware, async (req, res) => {
    try {
        const { titulo, login, senha, url } = req.body;
        const forca = calcularForcaSenha(senha);
        const result = await pool.query(
            `UPDATE senhas
             SET titulo = $1, login_conta = $2, senha_criptografada = $3, url_site = $4, forca_senha = $5, atualizado_em = CURRENT_TIMESTAMP
             WHERE id = $6 AND usuario_id = $7 RETURNING *`,
            [titulo, login, encryptText(senha), url || '', forca, req.params.id, req.user.id]
        );
        if (result.rowCount === 0) return res.status(404).json({ error: 'Senha não encontrada.' });
        const r = result.rows[0];
        res.json({
            id: r.id,
            titulo: r.titulo,
            login: r.login_conta,
            senha: decryptText(r.senha_criptografada),
            url: r.url_site || '',
            forca_senha: r.forca_senha
        });
    } catch (err) {
        console.error('Erro PUT /api/senhas/:id:', err);
        res.status(500).json({ error: 'Erro ao atualizar senha.' });
    }
});

app.delete('/api/senhas/:id', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('DELETE FROM senhas WHERE id = $1 AND usuario_id = $2', [req.params.id, req.user.id]);
        if (result.rowCount === 0) return res.status(404).json({ error: 'Senha não encontrada.' });
        res.json({ ok: true });
    } catch (err) {
        console.error('Erro DELETE /api/senhas/:id:', err);
        res.status(500).json({ error: 'Erro ao excluir senha.' });
    }
});

// --- NOTAS SEGURAS ---
app.get('/api/notas', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM notas_seguras WHERE usuario_id = $1 ORDER BY id DESC', [req.user.id]);
        res.json(result.rows.map(r => ({
            id: r.id,
            titulo: r.titulo,
            conteudo: decryptText(r.conteudo_criptografado),
            criado_em: r.criado_em
        })));
    } catch (err) {
        console.error('Erro GET /api/notas:', err);
        res.status(500).json({ error: 'Erro ao buscar notas.' });
    }
});

app.post('/api/notas', authMiddleware, async (req, res) => {
    try {
        const { titulo, conteudo } = req.body;
        const result = await pool.query(
            `INSERT INTO notas_seguras (usuario_id, titulo, conteudo_criptografado)
             VALUES ($1, $2, $3) RETURNING *`,
            [req.user.id, titulo, encryptText(conteudo)]
        );
        const r = result.rows[0];
        res.status(201).json({ id: r.id, titulo: r.titulo, conteudo: decryptText(r.conteudo_criptografado) });
    } catch (err) {
        console.error('Erro POST /api/notas:', err);
        res.status(500).json({ error: 'Erro ao salvar nota.' });
    }
});

app.put('/api/notas/:id', authMiddleware, async (req, res) => {
    try {
        const { titulo, conteudo } = req.body;
        const result = await pool.query(
            `UPDATE notas_seguras SET titulo = $1, conteudo_criptografado = $2
             WHERE id = $3 AND usuario_id = $4 RETURNING *`,
            [titulo, encryptText(conteudo), req.params.id, req.user.id]
        );
        if (result.rowCount === 0) return res.status(404).json({ error: 'Nota não encontrada.' });
        const r = result.rows[0];
        res.json({ id: r.id, titulo: r.titulo, conteudo: decryptText(r.conteudo_criptografado) });
    } catch (err) {
        console.error('Erro PUT /api/notas/:id:', err);
        res.status(500).json({ error: 'Erro ao atualizar nota.' });
    }
});

app.delete('/api/notas/:id', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('DELETE FROM notas_seguras WHERE id = $1 AND usuario_id = $2', [req.params.id, req.user.id]);
        if (result.rowCount === 0) return res.status(404).json({ error: 'Nota não encontrada.' });
        res.json({ ok: true });
    } catch (err) {
        console.error('Erro DELETE /api/notas/:id:', err);
        res.status(500).json({ error: 'Erro ao excluir nota.' });
    }
});

// --- CARTÕES ---
app.get('/api/cartoes', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM cartoes WHERE usuario_id = $1 ORDER BY id DESC', [req.user.id]);
        res.json(result.rows.map(r => ({
            id: r.id,
            nome: r.apelido_cartao,
            titular: r.nome_titular,
            numero: decryptText(r.numero_criptografado),
            ultimos_4_digitos: r.ultimos_4_digitos,
            validade: r.validade,
            cvv: decryptText(r.cvv_criptografado)
        })));
    } catch (err) {
        console.error('Erro GET /api/cartoes:', err);
        res.status(500).json({ error: 'Erro ao buscar cartões.' });
    }
});

app.post('/api/cartoes', authMiddleware, async (req, res) => {
    try {
        const { nome, titular, numero, validade, cvv } = req.body;
        const digitsOnly = String(numero || '').replace(/\D/g, '');
        const ultimos4 = digitsOnly.slice(-4).padStart(4, '0');
        const validadeFormatada = String(validade || '').slice(0, 5).padEnd(5, ' ');

        const result = await pool.query(
            `INSERT INTO cartoes (usuario_id, apelido_cartao, nome_titular, numero_criptografado, ultimos_4_digitos, validade, cvv_criptografado)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
            [req.user.id, nome, titular, encryptText(numero), ultimos4, validadeFormatada, encryptText(cvv)]
        );
        const r = result.rows[0];
        res.status(201).json({
            id: r.id,
            nome: r.apelido_cartao,
            titular: r.nome_titular,
            numero: decryptText(r.numero_criptografado),
            ultimos_4_digitos: r.ultimos_4_digitos,
            validade: r.validade,
            cvv: decryptText(r.cvv_criptografado)
        });
    } catch (err) {
        console.error('Erro POST /api/cartoes:', err);
        res.status(500).json({ error: 'Erro ao salvar cartão.' });
    }
});

app.put('/api/cartoes/:id', authMiddleware, async (req, res) => {
    try {
        const { nome, titular, numero, validade, cvv } = req.body;
        const digitsOnly = String(numero || '').replace(/\D/g, '');
        const ultimos4 = digitsOnly.slice(-4).padStart(4, '0');
        const validadeFormatada = String(validade || '').slice(0, 5).padEnd(5, ' ');

        const result = await pool.query(
            `UPDATE cartoes
             SET apelido_cartao = $1, nome_titular = $2, numero_criptografado = $3, ultimos_4_digitos = $4, validade = $5, cvv_criptografado = $6
             WHERE id = $7 AND usuario_id = $8 RETURNING *`,
            [nome, titular, encryptText(numero), ultimos4, validadeFormatada, encryptText(cvv), req.params.id, req.user.id]
        );
        if (result.rowCount === 0) return res.status(404).json({ error: 'Cartão não encontrado.' });
        const r = result.rows[0];
        res.json({
            id: r.id,
            nome: r.apelido_cartao,
            titular: r.nome_titular,
            numero: decryptText(r.numero_criptografado),
            ultimos_4_digitos: r.ultimos_4_digitos,
            validade: r.validade,
            cvv: decryptText(r.cvv_criptografado)
        });
    } catch (err) {
        console.error('Erro PUT /api/cartoes/:id:', err);
        res.status(500).json({ error: 'Erro ao atualizar cartão.' });
    }
});

app.delete('/api/cartoes/:id', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('DELETE FROM cartoes WHERE id = $1 AND usuario_id = $2', [req.params.id, req.user.id]);
        if (result.rowCount === 0) return res.status(404).json({ error: 'Cartão não encontrado.' });
        res.json({ ok: true });
    } catch (err) {
        console.error('Erro DELETE /api/cartoes/:id:', err);
        res.status(500).json({ error: 'Erro ao excluir cartão.' });
    }
});

// --- ENDEREÇOS ---
app.get('/api/enderecos', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM enderecos WHERE usuario_id = $1 ORDER BY id DESC', [req.user.id]);
        res.json(result.rows);
    } catch (err) {
        console.error('Erro GET /api/enderecos:', err);
        res.status(500).json({ error: 'Erro ao buscar endereços.' });
    }
});

app.post('/api/enderecos', authMiddleware, async (req, res) => {
    try {
        const { titulo, rua, numero, complemento, cidade, estado, cep, pais } = req.body;
        const result = await pool.query(
            `INSERT INTO enderecos (usuario_id, titulo, rua, numero, complemento, cidade, estado, cep, pais)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
            [req.user.id, titulo, rua, numero, complemento || '', cidade, estado, cep, pais || 'Brasil']
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Erro POST /api/enderecos:', err);
        res.status(500).json({ error: 'Erro ao salvar endereço.' });
    }
});

app.put('/api/enderecos/:id', authMiddleware, async (req, res) => {
    try {
        const { titulo, rua, numero, complemento, cidade, estado, cep, pais } = req.body;
        const result = await pool.query(
            `UPDATE enderecos
             SET titulo = $1, rua = $2, numero = $3, complemento = $4, cidade = $5, estado = $6, cep = $7, pais = $8
             WHERE id = $9 AND usuario_id = $10 RETURNING *`,
            [titulo, rua, numero, complemento || '', cidade, estado, cep, pais || 'Brasil', req.params.id, req.user.id]
        );
        if (result.rowCount === 0) return res.status(404).json({ error: 'Endereço não encontrado.' });
        res.json(result.rows[0]);
    } catch (err) {
        console.error('Erro PUT /api/enderecos/:id:', err);
        res.status(500).json({ error: 'Erro ao atualizar endereço.' });
    }
});

app.delete('/api/enderecos/:id', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('DELETE FROM enderecos WHERE id = $1 AND usuario_id = $2', [req.params.id, req.user.id]);
        if (result.rowCount === 0) return res.status(404).json({ error: 'Endereço não encontrado.' });
        res.json({ ok: true });
    } catch (err) {
        console.error('Erro DELETE /api/enderecos/:id:', err);
        res.status(500).json({ error: 'Erro ao excluir endereço.' });
    }
});

// --- DOCUMENTOS ---
app.get('/api/documentos', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM documentos WHERE usuario_id = $1 ORDER BY id DESC', [req.user.id]);
        res.json(result.rows.map(r => ({
            id: r.id,
            titulo: r.titulo,
            fileName: r.nome_arquivo,
            caminho_storage: r.caminho_storage,
            tamanho_bytes: r.tamanho_bytes,
            enviado_em: r.enviado_em
        })));
    } catch (err) {
        console.error('Erro GET /api/documentos:', err);
        res.status(500).json({ error: 'Erro ao buscar documentos.' });
    }
});

app.post('/api/documentos', authMiddleware, async (req, res) => {
    try {
        const { titulo, fileName, tamanho_bytes } = req.body;
        const safeName = fileName || 'arquivo';
        const caminhoStorage = `vault/${req.user.id}/${Date.now()}-${safeName}`;
        const result = await pool.query(
            `INSERT INTO documentos (usuario_id, titulo, nome_arquivo, caminho_storage, tamanho_bytes)
             VALUES ($1, $2, $3, $4, $5) RETURNING *`,
            [req.user.id, titulo, safeName, caminhoStorage, Number(tamanho_bytes) || 0]
        );
        const r = result.rows[0];
        res.status(201).json({
            id: r.id,
            titulo: r.titulo,
            fileName: r.nome_arquivo,
            caminho_storage: r.caminho_storage,
            tamanho_bytes: r.tamanho_bytes
        });
    } catch (err) {
        console.error('Erro POST /api/documentos:', err);
        res.status(500).json({ error: 'Erro ao salvar documento.' });
    }
});

app.put('/api/documentos/:id', authMiddleware, async (req, res) => {
    try {
        const { titulo, fileName, tamanho_bytes } = req.body;
        const atual = await pool.query('SELECT * FROM documentos WHERE id = $1 AND usuario_id = $2', [req.params.id, req.user.id]);
        if (atual.rowCount === 0) return res.status(404).json({ error: 'Documento não encontrado.' });

        const antigo = atual.rows[0];
        const novoNome = fileName || antigo.nome_arquivo;
        const novoTamanho = tamanho_bytes !== undefined ? Number(tamanho_bytes) : antigo.tamanho_bytes;

        const result = await pool.query(
            `UPDATE documentos SET titulo = $1, nome_arquivo = $2, tamanho_bytes = $3
             WHERE id = $4 AND usuario_id = $5 RETURNING *`,
            [titulo, novoNome, novoTamanho, req.params.id, req.user.id]
        );
        const r = result.rows[0];
        res.json({
            id: r.id,
            titulo: r.titulo,
            fileName: r.nome_arquivo,
            caminho_storage: r.caminho_storage,
            tamanho_bytes: r.tamanho_bytes
        });
    } catch (err) {
        console.error('Erro PUT /api/documentos/:id:', err);
        res.status(500).json({ error: 'Erro ao atualizar documento.' });
    }
});

app.delete('/api/documentos/:id', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('DELETE FROM documentos WHERE id = $1 AND usuario_id = $2', [req.params.id, req.user.id]);
        if (result.rowCount === 0) return res.status(404).json({ error: 'Documento não encontrado.' });
        res.json({ ok: true });
    } catch (err) {
        console.error('Erro DELETE /api/documentos/:id:', err);
        res.status(500).json({ error: 'Erro ao excluir documento.' });
    }
});

// --- COMPARTILHAMENTOS ---
app.get('/api/compartilhamentos', authMiddleware, async (req, res) => {
    try {
        const enviadosRes = await pool.query(
            'SELECT * FROM compartilhamentos WHERE remetente_id = $1 ORDER BY id DESC',
            [req.user.id]
        );
        const recebidosRes = await pool.query(
            `SELECT c.*, u.email AS remetente_email, u.nome AS remetente_nome
             FROM compartilhamentos c
             JOIN usuarios u ON u.id = c.remetente_id
             WHERE LOWER(c.email_destinatario) = LOWER($1)
             ORDER BY c.id DESC`,
            [req.user.email]
        );

        const senhasUser = await pool.query('SELECT id, titulo, login_conta FROM senhas WHERE usuario_id = $1', [req.user.id]);
        const notasUser = await pool.query('SELECT id, titulo FROM notas_seguras WHERE usuario_id = $1', [req.user.id]);

        const enviados = enviadosRes.rows.map(c => {
            let itemTitulo = `Item #${c.item_id}`;
            if (c.tipo_item === 'senha') {
                const s = senhasUser.rows.find(x => x.id === c.item_id);
                if (s) itemTitulo = `${s.titulo} (${s.login_conta})`;
            } else if (c.tipo_item === 'nota') {
                const n = notasUser.rows.find(x => x.id === c.item_id);
                if (n) itemTitulo = n.titulo;
            }
            return {
                id: c.id,
                itemId: c.item_id,
                itemTitulo,
                tipo: c.tipo_item,
                email: c.email_destinatario,
                permissao: c.permissao,
                compartilhado_em: c.compartilhado_em
            };
        });

        const recebidos = recebidosRes.rows.map(c => ({
            id: c.id,
            itemId: c.item_id,
            tipo: c.tipo_item,
            remetenteEmail: c.remetente_email,
            remetenteNome: c.remetente_nome,
            permissao: c.permissao,
            compartilhado_em: c.compartilhado_em
        }));

        res.json({ enviados, recebidos });
    } catch (err) {
        console.error('Erro GET /api/compartilhamentos:', err);
        res.status(500).json({ error: 'Erro ao buscar compartilhamentos.' });
    }
});

app.post('/api/compartilhamentos', authMiddleware, async (req, res) => {
    try {
        const { itemId, tipo, email, permissao } = req.body;
        if (!itemId || !tipo || !email) {
            return res.status(400).json({ error: 'Selecione o item e informe o email do destinatário.' });
        }

        const result = await pool.query(
            `INSERT INTO compartilhamentos (remetente_id, email_destinatario, tipo_item, item_id, permissao)
             VALUES ($1, $2, $3, $4, $5) RETURNING *`,
            [req.user.id, email.trim().toLowerCase(), tipo, Number(itemId), permissao === 'edicao' ? 'edicao' : 'leitura']
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Erro POST /api/compartilhamentos:', err);
        res.status(500).json({ error: 'Erro ao compartilhar item.' });
    }
});

app.delete('/api/compartilhamentos/:id', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query(
            'DELETE FROM compartilhamentos WHERE id = $1 AND remetente_id = $2',
            [req.params.id, req.user.id]
        );
        if (result.rowCount === 0) return res.status(404).json({ error: 'Compartilhamento não encontrado.' });
        res.json({ ok: true });
    } catch (err) {
        console.error('Erro DELETE /api/compartilhamentos/:id:', err);
        res.status(500).json({ error: 'Erro ao revogar compartilhamento.' });
    }
});

app.get('/', (req, res) => {
    const publicLogin = path.join(__dirname, 'public', 'login.html');
    const rootLogin = path.join(__dirname, 'login.html');
    if (fs.existsSync(publicLogin)) {
        return res.sendFile(publicLogin);
    }
    if (fs.existsSync(rootLogin)) {
        return res.sendFile(rootLogin);
    }
    res.status(404).send('login.html não encontrado.');
});

app.listen(PORT, () => {
    console.log(`Servidor MeuCofre Seguro rodando na porta ${PORT}`);
});
