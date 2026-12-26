---
layout: post
title: "Gaming on Linux and running games"
section: other
date: 2026-12-26
---

# Gaming on Linux and running games

## Gaming on Linux today

There has never been an easier time to run games on Linux! Benchmarks show Linux going head-to-head with Windows, and sometimes out performing it on the same hardware.

There was a time when gaming on Linux was a dream that had yet to come true. Then Valve changed everything. With Proton, a compatibility layer built on top of Wine. Valve made thousands of Windows games run on Linux without the original publishers lifting a finger. Instead of emulating Windows hardware, Proton translates native Windows system calls directly into Linux system calls in real time, allowing games to run with near-native performance 

## Installing a game using Heroic Games Launcher 

In this blog post, I will show you how you can install a game through a legit copy of NFS Hot Pursuit 2010 that I bought legitimately. We can install it and run it using Heroic Games Launcher. You can also use Steam, but I prefer HGL because of personal preference. 

But first, you need to install heroic games launcher. 
Here is a quick command list for some linux distros 
### Arch (and arch based distros)
```
yay -S heroic-games-launcher-bin
# or
paru -S heroic-games-launcher-bin
```
### Debian, Ubuntu & Derivatives 
```
cd ~/Downloads
sudo apt install ./Heroic*amd64.deb  # Download the .deb file from the HGL's github release page: https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher/releases
```

### Fedora & RPM-Based Distros (openSUSE, RHEL)

```
cd ~/Downloads
sudo dnf install ./Heroic*x86_64.rpm  # Download the .rpm file from HGL's GitHub releases page: https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher/releases
```

### Flatpak (SteamOS, Bazzite & Any Distro)

```
flatpak remote-add --if-not-exists flathub https://flathub.org
flatpak install flathub com.heroicgameslauncher.hgl
```
### AppImage (Portable / Any Distro)
```
cd ~/Downloads
chmod +x Heroic*x86_64.AppImage  # Download the .AppImage file from HGL's GitHub releases page: https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher/releases
./Heroic*x86_64.AppImage
```
## Running your desired game (Pre-installed / Portable games)
Since my copy of Need for Speed Hot Pursuit is portable, I don't have to run the installer for it. If your game has an installer, I will list the steps below somewhere for installer based games as well. 

Go to Library -> Add Game and then: 

Firstly, enter the name for your game in "Game/App title" and it will automatically have an image pulled up! (if the game is popular)
Secondly, select the OS the executable file is for, since mine is for Windows, I selected Windows 
And then, press the Folder icon and find the executable file for the game  

![Adding a game in Heroic Games Launcher](/assets/img/other/game-title.png) 

Now, I right clicked the new entry for Hot Pursuit and in the Wine version, I selected Proton-GE. 

*Note: You might need to install Proton from Heroics `Wine Manager`*

*Note: Wine is better for applications, while Proton is better suited for games* 
 
![Selecting Proton-GE in Heroic](/assets/img/other/proton.png)

However, if you have a dual GPU setup like me (if you have an integrated graphics card and a dedicated one) then its a good idea to add environment variables which force your dedicated GPU. For me, I add a Wrapper command called `prime-run` which automatically does this for me (I think its Nvidia cards only, whereas AMD/Intel dual GPU users have to use the `DRI_PRIME=1` environment variable.) 

I went to Advanced -> scrolled down a lil bit -> and added the Wrapper command 

![Adding prime-run wrapper command in Heroic](/assets/img/other/prime-run.png) 

## Running your desired game (Installation based games)

If your game comes with an installer instead of being portable, then the process is mostly the same, except you have to run a installer (for the game) first before pointing Heroic to the actual game executable.

Go to Library -> Add Game and enter the name of the game. Select Windows as the OS, and then press the Folder icon to find the installer file (usually called `setup.exe` or something similar).

Select Proton-GE as your Wine version, if you have a dual GPU setup, you can also add `prime-run` as your Wrapper command to make sure the game uses your dedicated GPU.

Now, press Play and the installer should open

You can install the game just like you normally would on Windows. Take note of the installation directory since that will be the place where the future executable file for the game will be at

When the installation is complete, right click the game entry and go to Edit. You will need to change the executable path to the actual `.exe` file of the game. You can find the .exe file where the installation directory is at (as you noted in the previous step), you should be able to find it somewhere under `~/Games/Heroic/Prefixes/`, inside the `drive_c` folder for that game.

*Note: If you change the installation directory, make sure you know where the game is being installed. Keeping everything in the same place makes things much easier.*

## Little things that might fix your game

A game might not launch properly, or you might run into missing DLL errors or something else. There are a few things you can try to fix it: 

- If your game refuses to launch, try switching to a different Proton or Wine version. Some older games work better with an older Proton-GE release instead of the latest one.

- If you get missing DLL errors, you can use Heroic's Winetricks option in the game settings to install additional dependencies. For example, `vcrun2022` is one of the Visual C++ runtimes that some games require. Check the game's ProtonDB page first to see what dependencies it actually needs.

- If your game crashes on startup, checking logs is always helpful (Right Click the game entry -> Logs)
## Wrapping up

Thank you for reading my article! I enjoyed writing this. If you liked it too, please star this github directory: https://github.com/zedd9001/zedd9001.github.io/
- zedd9001
