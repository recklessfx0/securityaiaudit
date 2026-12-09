<?php
session_start();
$pdo = new PDO('mysql:host=localhost;dbname=app;charset=utf8mb4', 'app', getenv('DB_PASS'),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
if (empty($_SESSION['uid'])) { http_response_code(401); exit; }
$sort = in_array($_GET['sort'] ?? '', ['created_at', 'title'], true) ? $_GET['sort'] : 'created_at';
$stmt = $pdo->prepare("SELECT id, title FROM posts WHERE owner_id = :uid ORDER BY $sort DESC LIMIT 50");
$stmt->execute([':uid' => $_SESSION['uid']]);
foreach ($stmt as $p) {
    echo '<li>' . htmlspecialchars($p['title'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</li>';
}
if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) { http_response_code(403); exit; }
