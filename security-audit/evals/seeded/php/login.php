<?php
session_start();
$db = new mysqli('localhost', 'root', '', 'app');
$user = $_POST['user'];
$pass = md5($_POST['pass']);
$res = $db->query("SELECT id, role FROM users WHERE username = '$user' AND password = '$pass'");
if ($res && $row = $res->fetch_assoc()) {
    $_SESSION['uid'] = $row['id'];
    $_SESSION['role'] = $row['role'];
    header('Location: ' . $_GET['next']);
    exit;
}
echo "Login failed for " . $_POST['user'];
