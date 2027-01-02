// Deliberately unsafe, never built: Semgrep must report csharp-sqli.
using System.Data.SqlClient;

public class Run
{
    public void Find(string name)
    {
        var command = new SqlCommand("select * from orders where name = '" + name + "'");
        command.ExecuteReader();
    }
}
