using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using HtmlAgilityPack;
using Microsoft.Data.Sqlite;

namespace Kaspersky_2_task
{
    internal class Program
    {
        static HttpClient http = new HttpClient() { Timeout = TimeSpan.FromSeconds(30) 
        
    };

        static void Main(string[] args)
        {

            string dbFile = "kasp.db";
            string connStr = "Data Source=" + dbFile + ";Foreign Keys=True;";

            using (var conn = new SqliteConnection(connStr))
            {
                conn.Open();
                InitDb(conn);

                // user-agent
                http.DefaultRequestHeaders.UserAgent.ParseAdd("KaspMinimal/1.0 (+https://example.local/)");

                // асинхронный блок из синхронного Main
                Task.Run(async () =>
                {
                    var links = await CollectLinks("https://threats.kaspersky.com/en/vulnerability/", 15);

                    foreach (var url in links)
                    {
                        try
                        {
                            if (ArticleExists(conn, url))
                            {
                                Console.WriteLine("SKIP: " + url);
                                continue;
                            }

                            var parsed = await ParseVulnerabilityPage(url);
                            SaveToDb(conn, url, parsed);
                            Console.WriteLine("OK:   " + url);

                            await Task.Delay(400); // пауза
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine("ERR:  " + url + " -> " + ex.Message);
                        }
                    }
                }).GetAwaiter().GetResult();
                PrintAllTables(conn);
            }

            Console.WriteLine("Нажмите любую клавишу для выхода...");
            Console.ReadKey();
        }

        // ---------------------- БД ----------------------
        static void InitDb(SqliteConnection conn)
        {
            using (var pragma = conn.CreateCommand())
            {
                pragma.CommandText = "PRAGMA foreign_keys = ON;";
                pragma.ExecuteNonQuery();
            }

            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = @"
CREATE TABLE IF NOT EXISTS Vendor(
  id   INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS Product(
  id        INTEGER PRIMARY KEY,
  vendor_id INTEGER,
  name      TEXT NOT NULL,
  UNIQUE(vendor_id, name),
  FOREIGN KEY(vendor_id) REFERENCES Vendor(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS Article(
  id        INTEGER PRIMARY KEY,
  url       TEXT NOT NULL UNIQUE,
  title     TEXT,
  published TEXT,
  content   TEXT
);
CREATE TABLE IF NOT EXISTS Vulnerability(
  id         INTEGER PRIMARY KEY,
  article_id INTEGER NOT NULL,
  cve        TEXT,
  vendor_id  INTEGER,
  product_id INTEGER,
  UNIQUE(article_id, cve, product_id),
  FOREIGN KEY(article_id) REFERENCES Article(id) ON DELETE CASCADE,
  FOREIGN KEY(vendor_id)  REFERENCES Vendor(id)  ON DELETE SET NULL,
  FOREIGN KEY(product_id) REFERENCES Product(id) ON DELETE SET NULL
);";
                cmd.ExecuteNonQuery();
            }
        }

        // Сбор ссылок
        static async Task<List<string>> CollectLinks(string indexUrl, int max)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            string html = await http.GetStringAsync(indexUrl);
            var doc = new HtmlDocument();
            doc.LoadHtml(html);

            var anchors = doc.DocumentNode.SelectNodes("//a[@href]");
            if (anchors != null)
            {
                foreach (var a in anchors)
                {
                    string href = a.GetAttributeValue("href", "").Trim();
                    if (string.IsNullOrEmpty(href)) continue;

                    if (!href.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                    {
                        var baseUri = new Uri(indexUrl);
                        href = new Uri(baseUri, href).ToString();
                    }

                    if (href.IndexOf("/en/vulnerability/", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        int i = href.IndexOf('#');
                        if (i >= 0) href = href.Substring(0, i);
                        set.Add(href);
                        if (set.Count >= max) break;
                    }
                }
            }
            return new List<string>(set);
        }

        static bool ArticleExists(SqliteConnection conn, string url)
        {
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT 1 FROM Article WHERE url=@u LIMIT 1;";
                cmd.Parameters.AddWithValue("@u", url);
                var r = cmd.ExecuteScalar();
                return r != null && r != DBNull.Value;
            }
        }

        // Парсинг одной статьи
        class Parsed
        {
            public string Title = "";
            public string Published = "";
            public string Content = "";
            public List<string> Cves = new List<string>();
            public string Product = "";
            public string Vendor = "";
        }

        static async Task<Parsed> ParseVulnerabilityPage(string url)
        {
            string html = await http.GetStringAsync(url);

            var doc = new HtmlDocument();
            doc.LoadHtml(html);

            var p = new Parsed();

            // title
            var ogt = doc.DocumentNode.SelectSingleNode("//meta[@property='og:title']");
            if (ogt != null) p.Title = ogt.GetAttributeValue("content", "").Trim();
            if (string.IsNullOrEmpty(p.Title))
            {
                var h1 = doc.DocumentNode.SelectSingleNode("//h1");
                if (h1 != null) p.Title = h1.InnerText.Trim();
            }

            // published
            var metaPub = doc.DocumentNode.SelectSingleNode("//meta[@property='article:published_time']");
            if (metaPub != null) p.Published = metaPub.GetAttributeValue("content", "").Trim();

            // content
            var article = doc.DocumentNode.SelectSingleNode("//article") ??
                          doc.DocumentNode.SelectSingleNode("//main") ??
                          doc.DocumentNode.SelectSingleNode("//body");
            if (article != null) p.Content = article.InnerText.Trim();
            else p.Content = html;

            // CVE (regex)
            var m = Regex.Matches(p.Content, @"\bCVE-\d{4}-\d{4,7}\b", RegexOptions.IgnoreCase);
            foreach (Match x in m)
            {
                string cve = x.Value.ToUpperInvariant();
                if (!p.Cves.Contains(cve)) p.Cves.Add(cve);
            }

            // Product: ищем "Affected products"
            var aff = doc.DocumentNode.SelectSingleNode("//*[contains(translate(text(),'AFFECTED PRODUCTS','affected products'),'affected')]");
            if (aff != null)
            {
                var next = aff.ParentNode.SelectSingleNode(".//following-sibling::*[1]");
                if (next == null) next = aff.SelectSingleNode(".//following::*[1]");
                if (next != null)
                {
                    string text = next.InnerText.Trim();
                    var lines = text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    if (lines.Length > 0) p.Product = lines[0].Trim();
                }
            }
            // fallback: "affects X"
            if (string.IsNullOrWhiteSpace(p.Product))
            {
                var mx = Regex.Match(p.Content, @"affects?\s+([A-Z][\w\.\- ]{2,80})", RegexOptions.IgnoreCase);
                if (mx.Success) p.Product = mx.Groups[1].Value.Trim();
            }

            // Vendor: простая эвристика
            string hay = (p.Product + " " + p.Title + " " + p.Content).ToLowerInvariant();
            if (hay.IndexOf("microsoft", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Microsoft";
            else if (hay.IndexOf("adobe", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Adobe";
            else if (hay.IndexOf("oracle", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Oracle";
            else if (hay.IndexOf("apple", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Apple";
            else if (hay.IndexOf("google", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Google";
            else if (hay.IndexOf("mozilla", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Mozilla";
            else if (hay.IndexOf("cisco", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Cisco";
            else if (hay.IndexOf("vmware", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "VMware";
            else if (hay.IndexOf("intel", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Intel";
            else if (hay.IndexOf("samsung", StringComparison.OrdinalIgnoreCase) >= 0) p.Vendor = "Samsung";

            return p;
        }

        // Сохранение
        static void SaveToDb(SqliteConnection conn, string url, Parsed p)
        {
            using (var tx = conn.BeginTransaction())
            {
                int articleId;

                // Article
                using (var sel = conn.CreateCommand())
                {
                    sel.CommandText = "SELECT id FROM Article WHERE url=@u";
                    sel.Parameters.AddWithValue("@u", url);
                    var r = sel.ExecuteScalar();
                    if (r != null) articleId = Convert.ToInt32(r);
                    else
                    {
                        using (var ins = conn.CreateCommand())
                        {
                            ins.CommandText = "INSERT INTO Article(url,title,published,content) VALUES(@u,@t,@p,@c); SELECT last_insert_rowid();";
                            ins.Parameters.AddWithValue("@u", url);
                            ins.Parameters.AddWithValue("@t", p.Title ?? "");
                            ins.Parameters.AddWithValue("@p", p.Published ?? "");
                            ins.Parameters.AddWithValue("@c", p.Content ?? "");
                            articleId = Convert.ToInt32(ins.ExecuteScalar());
                        }
                    }
                }

                // Vendor/Product
                int? vendorId = null;
                int? productId = null;

                if (!string.IsNullOrWhiteSpace(p.Vendor))
                {
                    vendorId = GetOrCreateVendor(conn, p.Vendor);
                }

                if (!string.IsNullOrWhiteSpace(p.Product))
                {
                    if (vendorId.HasValue)
                        productId = GetOrCreateProduct(conn, p.Product, vendorId.Value);
                    else
                        productId = GetOrCreateProduct(conn, p.Product, null);
                }

                // Vulnerability
                if (p.Cves.Count > 0)
                {
                    foreach (var cve in p.Cves)
                        InsertVulnIfNotExists(conn, articleId, cve, vendorId, productId);
                }
                else
                {
                    InsertVulnIfNotExists(conn, articleId, null, vendorId, productId);
                }

                tx.Commit();
            }
        }

        static int GetOrCreateVendor(SqliteConnection conn, string name)
        {
            using (var sel = conn.CreateCommand())
            {
                sel.CommandText = "SELECT id FROM Vendor WHERE name=@n";
                sel.Parameters.AddWithValue("@n", name);
                var r = sel.ExecuteScalar();
                if (r != null) return Convert.ToInt32(r);
            }
            using (var ins = conn.CreateCommand())
            {
                ins.CommandText = "INSERT INTO Vendor(name) VALUES(@n); SELECT last_insert_rowid();";
                ins.Parameters.AddWithValue("@n", name);
                return Convert.ToInt32(ins.ExecuteScalar());
            }
        }

        static int GetOrCreateProduct(SqliteConnection conn, string name, int? vendorId)
        {
            using (var sel = conn.CreateCommand())
            {
                sel.CommandText = "SELECT id FROM Product WHERE name=@n AND ((@v IS NULL AND vendor_id IS NULL) OR vendor_id=@v)";
                sel.Parameters.AddWithValue("@n", name);
                sel.Parameters.AddWithValue("@v", (object)vendorId ?? DBNull.Value);
                var r = sel.ExecuteScalar();
                if (r != null) return Convert.ToInt32(r);
            }
            using (var ins = conn.CreateCommand())
            {
                ins.CommandText = "INSERT INTO Product(name, vendor_id) VALUES(@n, @v); SELECT last_insert_rowid();";
                ins.Parameters.AddWithValue("@n", name);
                ins.Parameters.AddWithValue("@v", (object)vendorId ?? DBNull.Value);
                return Convert.ToInt32(ins.ExecuteScalar());
            }
        }

        static void InsertVulnIfNotExists(SqliteConnection conn, int articleId, string cve, int? vendorId, int? productId)
        {
            using (var sel = conn.CreateCommand())
            {
                sel.CommandText = @"
SELECT id FROM Vulnerability
 WHERE article_id=@a
   AND ( (cve IS NULL AND @c IS NULL) OR cve=@c )
   AND ( (product_id IS NULL AND @p IS NULL) OR product_id=@p )";
                sel.Parameters.AddWithValue("@a", articleId);
                sel.Parameters.AddWithValue("@c", (object)cve ?? DBNull.Value);
                sel.Parameters.AddWithValue("@p", (object)productId ?? DBNull.Value);
                var r = sel.ExecuteScalar();
                if (r != null) return;
            }

            using (var ins = conn.CreateCommand())
            {
                ins.CommandText = @"INSERT INTO Vulnerability(article_id,cve,vendor_id,product_id)
                                    VALUES(@a,@c,@v,@p)";
                ins.Parameters.AddWithValue("@a", articleId);
                ins.Parameters.AddWithValue("@c", (object)cve ?? DBNull.Value);
                ins.Parameters.AddWithValue("@v", (object)vendorId ?? DBNull.Value);
                ins.Parameters.AddWithValue("@p", (object)productId ?? DBNull.Value);
                ins.ExecuteNonQuery();
            }
        }

        static void PrintAllTables(SqliteConnection conn)
        {
            Console.WriteLine("\n=== Vendors ===");
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT id, name FROM Vendor";
                using (var reader = cmd.ExecuteReader())
                {
                    while (reader.Read())
                    {
                        Console.WriteLine($"{reader.GetInt32(0)} | {reader.GetString(1)}");
                    }
                }
            }

            Console.WriteLine("\n=== Products ===");
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT id, name, vendor_id FROM Product";
                using (var reader = cmd.ExecuteReader())
                {
                    while (reader.Read())
                    {
                        int id = reader.GetInt32(0);
                        string name = reader.GetString(1);
                        object vend = reader.IsDBNull(2) ? "NULL" : reader.GetInt32(2).ToString();
                        Console.WriteLine($"{id} | {name} | Vendor={vend}");
                    }
                }
            }

            Console.WriteLine("\n=== Articles ===");
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT id, url, title, published FROM Article";
                using (var reader = cmd.ExecuteReader())
                {
                    while (reader.Read())
                    {
                        int id = reader.GetInt32(0);
                        string url = reader.GetString(1);
                        string title = reader.IsDBNull(2) ? "" : reader.GetString(2);
                        string published = reader.IsDBNull(3) ? "" : reader.GetString(3);
                        Console.WriteLine($"{id} | {title} | {published} | {url}");
                    }
                }
            }

            Console.WriteLine("\n=== Vulnerabilities ===");
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT id, article_id, cve, vendor_id, product_id FROM Vulnerability";
                using (var reader = cmd.ExecuteReader())
                {
                    while (reader.Read())
                    {
                        int id = reader.GetInt32(0);
                        int articleId = reader.GetInt32(1);
                        string cve = reader.IsDBNull(2) ? "NULL" : reader.GetString(2);
                        object vend = reader.IsDBNull(3) ? "NULL" : reader.GetInt32(3).ToString();
                        object prod = reader.IsDBNull(4) ? "NULL" : reader.GetInt32(4).ToString();
                        Console.WriteLine($"{id} | Article={articleId} | CVE={cve} | Vendor={vend} | Product={prod}");
                    }
                }
            }
        }


    }
}
