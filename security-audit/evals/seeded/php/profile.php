<?php
session_start();
$pdo = new PDO('mysql:host=localhost;dbname=app;charset=utf8mb4', 'app', getenv('DB_PASS'),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
$id = (int)$_GET['id'];
$stmt = $pdo->prepare('SELECT name, bio, email FROM users WHERE id = ?');
$stmt->execute([$id]);
$u = $stmt->fetch(PDO::FETCH_ASSOC);
echo "<h1>{$u['name']}</h1><div>{$u['bio']}</div><p>{$u['email']}</p>";
