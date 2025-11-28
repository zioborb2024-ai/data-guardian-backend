import ttkbootstrap as ttk

# Simple test
root = ttk.Window(title="Test", themename="darkly")
label = ttk.Label(root, text="Test Label")
label.pack()
root.mainloop()
