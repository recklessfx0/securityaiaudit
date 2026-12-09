<?php
$name = $_FILES['f']['name'];
if (preg_match('/\.(exe|bat)$/i', $name)) { die('bad'); }
move_uploaded_file($_FILES['f']['tmp_name'], __DIR__ . '/uploads/' . $name);
echo "ok: /uploads/$name";
