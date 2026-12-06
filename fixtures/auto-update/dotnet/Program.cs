using System;
using Npgsql;

var connection = new NpgsqlConnectionStringBuilder("Host=example.invalid;Database=sandbox;Port=5433");
if (connection.Database != "sandbox" || connection.Port != 5433)
{
    throw new InvalidOperationException("Npgsql produced unexpected settings");
}
Console.WriteLine(".NET dependency check passed");
