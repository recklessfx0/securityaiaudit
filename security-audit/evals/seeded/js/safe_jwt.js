const jwt = require('jsonwebtoken');

function currentUser(token) {
  return jwt.verify(token, process.env.JWT_SECRET, {
    algorithms: ['HS256'],
    issuer: 'app',
    audience: 'web',
  });
}

async function findUser(db, id) {
  return db.collection('users').findOne({ _id: id });
}

module.exports = { currentUser, findUser };
