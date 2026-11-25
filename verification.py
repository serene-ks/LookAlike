import torch

device = torch.device("cuda")

x = torch.randn(3000, 3000, device=device)
y = torch.matmul(x, x)

print("Device:", y.device)
print("GPU:", torch.cuda.get_device_name(0))
print("GPU memory allocated:",
      round(torch.cuda.memory_allocated() / 1024**2, 2), "MB")