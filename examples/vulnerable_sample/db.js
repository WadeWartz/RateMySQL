const mysql = require('mysql2');

const connection = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'test',
  multiStatements: true,
  ssl: false
});

function findProduct(req, res) {
  const category = req.query.category;
  // Vulnerable template literal SQL query
  connection.query(`SELECT * FROM products WHERE category = '${category}'`, (err, results) => {
    res.json(results);
  });
}
